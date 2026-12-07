import { afterEach, describe, expect, test } from "bun:test";
import {
  appendFileSync,
  closeSync,
  fstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readSync,
  renameSync,
  rmSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { DirectoryConsentStore } from "../src/adapters/consents.ts";
import { discoverSessions } from "../src/adapters/discover.ts";
import type { SubagentStatus } from "../src/core/model.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import { MAX_SUBAGENT_TREE_DEPTH, SubagentTracker } from "../src/core/subagent.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";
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
  src: string;
  alt: string;
  style: Record<string, string>;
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
    src: "",
    alt: "",
    style: {},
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
  useFakeTimeouts?: boolean;
  disableAbortController?: boolean;
  trackTtlButtons?: boolean;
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
  // Mirror initial HTML markup where both views start hidden before boot() runs.
  getEl("knock-view").classList.add("hidden");
  getEl("live-view").classList.add("hidden");
  getEl("g-gap-notice").classList.add("hidden");

  const createdImages: FakeEl[] = [];
  const feedEl = getEl("g-feed");
  feedEl.querySelectorAll = (sel: string) => {
    if (sel === "[data-img-slot]") {
      const slots: FakeEl[] = [];
      const re = /data-img-slot="([^"]+)"/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(feedEl.innerHTML)) !== null) {
        const slot = makeFakeEl("div");
        slot.setAttribute("data-img-slot", m[1]!);
        slots.push(slot);
      }
      return slots;
    }
    return [];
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
  const timeoutCallbacks = new Map<number, { fn: () => void; ms: number }>();
  let nextIntervalId = 1;
  let nextTimeoutId = 1;

  const ttlButtons: FakeEl[] = opts.trackTtlButtons
    ? ["4h", "1h", "30m"].map((preset) => {
        const btn = makeFakeEl("button");
        btn.setAttribute("data-ttl", preset);
        if (preset === "4h") {
          btn.classList.add("active");
          btn.setAttribute("aria-pressed", "true");
        } else {
          btn.setAttribute("aria-pressed", "false");
        }
        return btn;
      })
    : [];

  const fakeDoc = {
    visibilityState: "visible",
    body: { dataset },
    getElementById: (id: string) => getEl(id),
    querySelectorAll: (sel: string) => (sel === "[data-ttl]" ? ttlButtons : []),
    createElement: (tag: string) => {
      const el = makeFakeEl(tag);
      if (tag.toLowerCase() === "img") createdImages.push(el);
      return el;
    },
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
    "AbortController",
    `${scriptBody}
    return {
      fetchSessions,
      fetchActiveShare,
      fetchConsents,
      grantConsent,
      revokeConsent,
      refreshAll,
      maybeRefreshBearer,
      pollNonceBind,
      stopNoncePolling,
      selectCandidateExplicitly,
      requestHistoryPreview,
      startShare,
      stopShare,
      updateLiveShareOption,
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
        activeShareRequestSeq,
        sessionsRequestSeq,
        consentsRequestSeq,
        consentsList: consentsList.slice(),
        consentSuggestions: consentSuggestions.slice(),
        currentSnapshotId,
        currentSessions: currentSessions.slice(),
        pinnedSessionKey,
        explicitlySelectedKey,
        pinnedSessionObj,
        pinnedSessionStale,
        approvedPreviewId,
        previewData,
        previewGeneration,
        selectedOptions,
        nonceStatusText,
        activeNonce,
        bindGeneration,
        noncePollTimer,
        noncePollInFlightGen,
      }),
    };`,
  )(
    fakeWin,
    fakeDoc,
    { clipboard: { writeText: async () => {} } },
    opts.fetchImpl,
    opts.useFakeTimeouts
      ? (fn: () => void, ms: number) => {
          const id = nextTimeoutId++;
          timeoutCallbacks.set(id, { fn, ms });
          return id;
        }
      : setTimeout,
    opts.useFakeTimeouts
      ? (id: number) => {
          timeoutCallbacks.delete(id);
        }
      : clearTimeout,
    (fn: () => void, ms: number) => {
      intervalCallbacks.push({ fn, ms });
      return nextIntervalId++;
    },
    () => {},
    URL,
    URLSearchParams,
    crypto,
    opts.disableAbortController ? undefined : AbortController,
  ) as {
    fetchSessions: () => Promise<boolean>;
    fetchActiveShare: () => Promise<boolean>;
    fetchConsents: () => Promise<boolean>;
    grantConsent: (dirPath: string) => Promise<void>;
    revokeConsent: (consentId: string) => Promise<void>;
    refreshAll: () => Promise<void>;
    maybeRefreshBearer: () => Promise<void>;
    pollNonceBind: () => Promise<void>;
    stopNoncePolling: () => void;
    selectCandidateExplicitly: (k: string) => void;
    requestHistoryPreview: () => Promise<void>;
    startShare: (target: unknown, key: string) => Promise<void>;
    stopShare: () => Promise<void>;
    updateLiveShareOption: (kind: string, body: Record<string, unknown>) => Promise<void>;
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
      activeShareRequestSeq: number;
      sessionsRequestSeq: number;
      consentsRequestSeq: number;
      consentsList: Array<Record<string, unknown>>;
      consentSuggestions: Array<Record<string, unknown>>;
      currentSnapshotId: string;
      currentSessions: Array<Record<string, unknown>>;
      pinnedSessionKey: string;
      explicitlySelectedKey: string;
      pinnedSessionObj: Record<string, unknown> | null;
      pinnedSessionStale: boolean;
      approvedPreviewId: string;
      previewData: Record<string, unknown> | null;
      previewGeneration: number;
      selectedOptions: Record<string, unknown>;
      nonceStatusText: string;
      activeNonce: string | null;
      bindGeneration: number;
      noncePollTimer: unknown;
      noncePollInFlightGen: number | null;
    };
  };

  return {
    api,
    getEl,
    ttlButtons,
    intervalCallbacks,
    timeoutCallbacks,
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
  // Mirror initial HTML markup where both views start hidden before boot() runs.
  getEl("knock-view").classList.add("hidden");
  getEl("live-view").classList.add("hidden");
  getEl("g-gap-notice").classList.add("hidden");

  const createdImages: FakeEl[] = [];
  const feedEl = getEl("g-feed");
  feedEl.querySelectorAll = (sel: string) => {
    if (sel === "[data-img-slot]") {
      const slots: FakeEl[] = [];
      const re = /data-img-slot="([^"]+)"/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(feedEl.innerHTML)) !== null) {
        const slot = makeFakeEl("div");
        slot.setAttribute("data-img-slot", m[1]!);
        slots.push(slot);
      }
      return slots;
    }
    return [];
  };

  const docListeners = new Map<string, Array<(e: unknown) => void>>();
  const winListeners = new Map<string, Array<(e: unknown) => void>>();
  const scheduledTimeouts: Array<{ id: number; fn: () => void; ms: number; cleared: boolean }> = [];
  const scheduledIntervals: Array<{ id: number; fn: () => void; ms: number; cleared: boolean }> = [];
  let nextTimerId = 1;

  const metaTags = new Map<string, FakeEl>();
  const ensureMeta = (prop: string, initialContent = "") => {
    let el = metaTags.get(prop);
    if (!el) {
      el = makeFakeEl("meta");
      el.setAttribute("property", prop);
      el.setAttribute("content", initialContent);
      metaTags.set(prop, el);
    }
    return el;
  };
  ensureMeta("og:title", "peekfeed — Shared Session");
  ensureMeta("og:description", "Read-only live agent session");

  const fakeDoc = {
    title: "peekfeed — Shared Session",
    visibilityState: "visible",
    body: { dataset: { shareUrl: "https://guest.example.test" } },
    documentElement: { scrollHeight: 800 },
    getElementById: (id: string) => getEl(id),
    querySelector: (sel: string) => {
      const m = /^meta\[property="([^"]+)"\]$/.exec(sel);
      if (m) return ensureMeta(m[1]!);
      return null;
    },
    querySelectorAll: () => [],
    createElement: (tag: string) => {
      const el = makeFakeEl(tag);
      if (tag.toLowerCase() === "img") createdImages.push(el);
      return el;
    },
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
    addEventListener: (type: string, fn: (e: unknown) => void) => {
      const list = winListeners.get(type) ?? [];
      list.push(fn);
      winListeners.set(type, list);
    },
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

  const normalizedFetchImpl = (url: string, init?: RequestInit) => {
    try {
      const parsed = new URL(url, "https://guest.example.test");
      if (parsed.origin === "https://guest.example.test") {
        return opts.fetchImpl(`${parsed.pathname}${parsed.search}`, init);
      }
    } catch {
      // Fall through to raw URL.
    }
    return opts.fetchImpl(url, init);
  };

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
      refreshStatus,
      applyStatusSnapshot,
      resyncAfterDisclosureChange,
      fetchAuthorizedBacklog,
      pruneClientStateForDisclosure,
      addEventDedup,
      addSeqToOverflowRanges,
      upsertEventRecord,
      renderChatCard,
      renderFeed,
      toggleFileFilter,
      eventMatchesFile,
      eventMatchesQuery,
      isValidWireAttachment,
      isValidWireEventPayload,
      isValidStreamEventsPage,
      enterLive,
      setGuestAuth: (id, tok) => { guestId = id; guestToken = tok; },
      setSseErrored: (v) => { sseErrored = v; },
      setDisclosureLevel: (lvl) => { disclosureLevel = lvl; lastDisclosureLevel = lvl; },
      getState: () => ({
        streamState,
        disclosureLevel,
        currentDisclosureConfig,
        currentDisclosureRevision,
        lastSseDisclosureRevision,
        lastDisclosureSignature,
        disclosureResyncPending,
        activeResyncLiveBuffer: activeResyncLiveBuffer ? activeResyncLiveBuffer.items.map((x) => x.ev) : [],
        activeResyncLiveBufferOverflow: Boolean(activeResyncLiveBuffer && activeResyncLiveBuffer.overflowed),
        feedGapNotice: feedGapNotice ? Object.assign({}, feedGapNotice) : null,
        syncEpoch,
        guestId,
        guestToken,
        liveStarted,
        pollInFlight,
        statusRefreshInFlight,
        fallbackPollTimer,
        received: received.slice(),
        maxSeenSeq,
      }),
    };`,
  )(
    fakeWin,
    fakeDoc,
    { clipboard: { writeText: async () => {} } },
    normalizedFetchImpl,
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
    sendKnock: (name: string) => Promise<boolean>;
    pollApproval: () => Promise<void>;
    pollIncrementalEvents: (opts?: { waitMs?: number }) => Promise<void>;
    refreshStatus: () => Promise<void>;
    applyStatusSnapshot: (st: unknown, opts?: { fromResync?: boolean }) => void;
    resyncAfterDisclosureChange: (epoch?: number) => Promise<void>;
    fetchAuthorizedBacklog: (
      epoch: number,
      opts?: { replaceSameSeq?: boolean; rebuildSnapshot?: boolean },
    ) => Promise<{
      aborted: boolean;
      complete?: boolean;
      failed?: boolean;
      invalidPage?: boolean;
      status?: number;
      totalAdded: number;
    }>;
    pruneClientStateForDisclosure: (level: string, opts?: { stripRevocable?: boolean }) => void;
    addEventDedup: (ev: unknown, outcome?: unknown, opts?: { replaceSameSeq?: boolean }) => boolean;
    addSeqToOverflowRanges: (
      ranges: Array<{ lo: number; hi: number; count: number; maxCount?: number; exact: boolean }>,
      seq: number,
    ) => void;
    upsertEventRecord: (
      list: unknown[],
      byId: Map<string, unknown>,
      seenNoIdSeqs: Set<string>,
      ev: unknown,
      opts?: { replaceSameSeq?: boolean },
    ) => { changed: boolean; isNew: boolean; latestSeq: number | null };
    renderChatCard: (ev: unknown, idx: number, mode: "guest" | "host") => string;
    renderFeed: () => void;
    toggleFileFilter: (filePath: string) => void;
    eventMatchesFile: (ev: unknown, targetFile: string) => boolean;
    eventMatchesQuery: (ev: unknown, qLower: string) => boolean;
    isValidWireAttachment: (att: unknown) => boolean;
    isValidWireEventPayload: (ev: unknown) => boolean;
    isValidStreamEventsPage: (payload: unknown, requestedCursor: number) => boolean;
    enterLive: () => void;
    setGuestAuth: (id: string, tok: string) => void;
    setSseErrored: (v: boolean) => void;
    setDisclosureLevel: (lvl: string) => void;
    getState: () => {
      streamState: string;
      disclosureLevel: string;
      currentDisclosureConfig: Record<string, unknown> | null;
      currentDisclosureRevision: string | null;
      lastSseDisclosureRevision: string | null;
      lastDisclosureSignature: string | null;
      disclosureResyncPending: boolean;
      activeResyncLiveBuffer: Array<Record<string, unknown>>;
      activeResyncLiveBufferOverflow: boolean;
      feedGapNotice: {
        fromSeq: number;
        toSeq: number;
        missingCount: number | null;
        minLost: number;
        maxLost: number;
        reason: string;
      } | null;
      syncEpoch: number;
      guestId: string | null;
      guestToken: string | null;
      liveStarted: boolean;
      pollInFlight: boolean;
      statusRefreshInFlight: boolean;
      fallbackPollTimer: number | null;
      received: Array<Record<string, unknown>>;
      maxSeenSeq: number;
    };
  };

  return {
    api,
    getEl,
    getMeta: (prop: string) => ensureMeta(prop).getAttribute("content") ?? "",
    createdImages,
    scheduledTimeouts,
    scheduledIntervals,
    createdEventSources,
    dispatchWinEvent: (type: string, ev?: unknown) => {
      const hs = winListeners.get(type) ?? [];
      for (const fn of hs) fn(ev ?? {});
    },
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
    mkdirSync(workspaceDir, { recursive: true, mode: 0o755 });
    mkdirSync(join(workspaceDir, ".git"), { recursive: true, mode: 0o755 });

    activeLauncher = new PeekfeedLauncherServer({
      workspaceDir,
      renderHtml: renderLauncherPickerHtml,
      disableControlFile: true,
      consentConfigDir: join(tmpRoot, "consents-cfg"),
      discoverOptions: {
        claudeProjectsDir: join(tmpRoot, "empty-claude"),
        codexSessionsDir: join(tmpRoot, "empty-codex"),
        antigravityBrainDir: join(tmpRoot, "empty-agy"),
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

    // Explicitly force local-only mode so offline test runs never launch cloudflared
    const localOnlyBtn = makeFakeEl("button");
    localOnlyBtn.setAttribute("data-online", "false");
    h.dispatchDocClick(localOnlyBtn);
    expect(h.api.getState().selectedOptions.online).toBe(false);

    // Start a synthetic demo share through the picker UI (local-only)
    await h.api.startShare({ kind: "demo" }, "mode:demo");
    const startCall = observedResponses.find((r) => r.url === "/api/launcher/start");
    expect(startCall).toBeDefined();
    expect(startCall!.status).toBe(200);
    expect(startCall!.body?.online).toBe(false);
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

  test("Bug 3B: pollNonceBind requires verified identityHash when pin rotates and rejects same-ID different-inode replacements", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "peekfeed",
      tunnelAvailable: true,
    });

    // Scenario 1: currentSessions already rotated to pin_b_g2 with the SAME identityHash while bind returns old pin_b_g1 + identityHash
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
                {
                  id: "sess_a",
                  pin: `pin_a_g${sessionsGen}`,
                  identityHash: "ident_a_inode_1",
                  agent: "claude",
                  title: "Alpha",
                  updatedAt: Date.now() - 2000,
                  matchesWorkspace: true,
                },
                {
                  id: "sess_b",
                  pin: `pin_b_g${sessionsGen}`,
                  identityHash: "ident_b_inode_1",
                  agent: "codex",
                  title: "Beta",
                  updatedAt: Date.now() - 3000,
                  matchesWorkspace: true,
                },
              ],
            }),
          };
        }
        if (url === "/api/launcher/bind") {
          return { ok: true, status: 200, json: async () => ({ nonce: "pf-bind-rot", command: "echo pf-bind-rot" }) };
        }
        if (url === "/api/launcher/bind/pf-bind-rot") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              matched: true,
              status: "matched",
              pin: "pin_b_g1",
              id: "sess_b",
              identityHash: "ident_b_inode_1",
            }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));
    h.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 25));

    // Background refresh rotates pins to gen2 (same inode / identityHash) before bind poll returns gen1 pin
    sessionsGen = 2;
    await h.api.fetchSessions();

    await h.api.pollNonceBind();
    expect(h.api.getState().explicitlySelectedKey).toBe("pin_b_g2");
    expect(h.api.getState().pinnedSessionKey).toBe("pin_b_g2");
    expect(h.getEl("btn-ambiguous-start").disabled).toBe(false);
    expect(h.getEl("nonce-status-text").textContent).toBe("対象セッションを特定しました。");

    // Scenario 2: matched session is not in currentSessions yet -> awaits fetchSessions() then matches by verified identityHash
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
                  {
                    id: "sess_a",
                    pin: "pin_a_old",
                    identityHash: "ident_a_old",
                    agent: "claude",
                    title: "Alpha",
                    updatedAt: Date.now() - 2000,
                    matchesWorkspace: true,
                  },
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
                {
                  id: "sess_c",
                  pin: "pin_c_fresh",
                  identityHash: "ident_c_inode_1",
                  agent: "codex",
                  title: "Charlie",
                  updatedAt: Date.now() - 1000,
                  matchesWorkspace: true,
                },
              ],
            }),
          };
        }
        if (url === "/api/launcher/bind") {
          return { ok: true, status: 200, json: async () => ({ nonce: "pf-bind-refetch", command: "echo pf-bind-refetch" }) };
        }
        if (url === "/api/launcher/bind/pf-bind-refetch") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              matched: true,
              status: "matched",
              pin: "pin_c_old",
              id: "sess_c",
              identityHash: "ident_c_inode_1",
            }),
          };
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

    // Scenario 3 (Astra Finding 1): same-ID replacement transcript with a DIFFERENT identityHash MUST NOT be adopted
    let swapGen = 1;
    let swapIdentB = "ident_b_orig_inode";
    const h3 = createPickerHarness({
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
              ambiguousPins: [`pin_a_s${swapGen}`, `pin_b_s${swapGen}`],
              sessions: [
                {
                  id: "sess_a",
                  pin: `pin_a_s${swapGen}`,
                  identityHash: "ident_a_orig_inode",
                  agent: "claude",
                  title: "Alpha",
                  updatedAt: Date.now() - 2000,
                  matchesWorkspace: true,
                },
                {
                  id: "sess_b",
                  pin: `pin_b_s${swapGen}`,
                  identityHash: swapIdentB,
                  agent: "codex",
                  title: "Beta",
                  updatedAt: Date.now() - 3000,
                  matchesWorkspace: true,
                },
              ],
            }),
          };
        }
        if (url === "/api/launcher/bind") {
          return { ok: true, status: 200, json: async () => ({ nonce: "pf-bind-swap", command: "echo pf-bind-swap" }) };
        }
        if (url === "/api/launcher/bind/pf-bind-swap") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              matched: true,
              status: "matched",
              pin: "pin_b_s1",
              id: "sess_b",
              identityHash: "ident_b_orig_inode",
            }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));
    h3.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 25));

    // Replacement transcript keeps id "sess_b" while rotating pin and changing inode (identityHash)
    swapGen = 2;
    swapIdentB = "ident_b_DIFFERENT_INODE";
    await h3.api.fetchSessions();

    await h3.api.pollNonceBind();
    expect(h3.api.getState().explicitlySelectedKey).toBe("");
    expect(h3.api.getState().pinnedSessionKey).toBe("");
    expect(h3.getEl("btn-ambiguous-start").disabled).toBe(true);
    expect(h3.getEl("nonce-status-text").textContent).not.toBe("対象セッションを特定しました。");
    expect(h3.getEl("nonce-status-text").textContent).toContain("変更または消失");
  });

  test("Astra 2: manual refresh button and nonce poll coordinate with in-flight bearer rotation without 401 lockout", async () => {
    const html = renderLauncherPickerHtml({
      bootstrapMode: true,
      workspaceName: "peekfeed",
      tunnelAvailable: true,
    });

    // Window A: manual refresh + nonce poll triggered WHILE /api/launcher/refresh is already in flight
    let activeBearer = "bearer_v1";
    let releaseRefresh!: () => void;
    const refreshHold = new Promise<void>((r) => {
      releaseRefresh = r;
    });
    const observedCalls: Array<{ url: string; auth: string; status: number }> = [];

    const h = createPickerHarness({
      html,
      hash: "#bootstrap=boot_astra_2a",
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
          observedCalls.push({ url, auth, status: 401 });
          return { ok: false, status: 401, json: async () => ({ error: "unauthorized" }) };
        }
        if (url === "/api/launcher/refresh") {
          activeBearer = "bearer_v2";
          await refreshHold;
          observedCalls.push({ url, auth, status: 200 });
          return {
            ok: true,
            status: 200,
            json: async () => ({ sessionBearer: activeBearer, expiresAt: Date.now() + 900_000 }),
          };
        }
        observedCalls.push({ url, auth, status: 200 });
        if (url === "/api/launcher/active") return { ok: true, status: 200, json: async () => ({ active: false }) };
        if (url === "/api/launcher/consents") return { ok: true, status: 200, json: async () => ({ consents: [] }) };
        if (url === "/api/launcher/sessions") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ambiguous: true,
              ambiguousPins: ["pin_1", "pin_2"],
              sessions: [
                { id: "s1", pin: "pin_1", identityHash: "id_1", agent: "claude", title: "One", updatedAt: Date.now(), matchesWorkspace: true },
                { id: "s2", pin: "pin_2", identityHash: "id_2", agent: "codex", title: "Two", updatedAt: Date.now(), matchesWorkspace: true },
              ],
            }),
          };
        }
        if (url === "/api/launcher/bind") {
          return { ok: true, status: 200, json: async () => ({ nonce: "pf-bind-2a", command: "echo pf-bind-2a" }) };
        }
        if (url === "/api/launcher/bind/pf-bind-2a") {
          return { ok: true, status: 200, json: async () => ({ matched: false, status: "pending" }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 30));
    expect(h.api.getState().authState).toBe("ready");
    h.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 25));
    expect(h.api.getState().activeNonce).toBe("pf-bind-2a");

    observedCalls.length = 0;

    // Start bearer rotation -> server immediately invalidates bearer_v1 while response is held
    const refreshPromise = h.api.maybeRefreshBearer();
    await new Promise((r) => setTimeout(r, 10));

    // Fire manual refresh button AND nonce poll during the rotation window
    h.getEl("btn-refresh").click();
    const noncePollPromise = h.api.pollNonceBind();
    await new Promise((r) => setTimeout(r, 20));

    // Neither manual refresh nor nonce poll should have sent stale bearer_v1 while refresh is in flight
    expect(observedCalls.length).toBe(0);

    releaseRefresh();
    await Promise.all([refreshPromise, noncePollPromise]);
    await new Promise((r) => setTimeout(r, 30));

    expect(h.api.getState().authState).toBe("ready");
    expect(h.api.getState().sessionBearer).toBe("bearer_v2");
    expect(observedCalls.some((c) => c.status === 401)).toBe(false);
    const bindCall = observedCalls.find((c) => c.url === "/api/launcher/bind/pf-bind-2a");
    expect(bindCall).toBeDefined();
    expect(bindCall!.auth).toBe("Bearer bearer_v2");
    expect(bindCall!.status).toBe(200);
    const manualSessions = observedCalls.find((c) => c.url === "/api/launcher/sessions");
    expect(manualSessions).toBeDefined();
    expect(manualSessions!.auth).toBe("Bearer bearer_v2");
    expect(manualSessions!.status).toBe(200);
    h.api.stopNoncePolling();

    // Window B: manual refresh / nonce poll ALREADY in flight with bearer_v1 when rotation happens ->
    // stale-token 401 must NOT clear auth or discard rotated bearer_v2, and must retry cleanly with bearer_v2
    let activeBearerB = "bearer_b1";
    let releaseStaleSessions!: () => void;
    const staleSessionsHold = new Promise<void>((r) => {
      releaseStaleSessions = r;
    });
    let releaseRefreshB!: () => void;
    const refreshHoldB = new Promise<void>((r) => {
      releaseRefreshB = r;
    });
    let sessionsAttempts = 0;
    let sawFirstSessionsInFlight = false;

    const hB = createPickerHarness({
      html,
      hash: "#bootstrap=boot_astra_2b",
      fetchImpl: async (url, init) => {
        const hdrs = (init?.headers ?? {}) as Record<string, string>;
        const auth = hdrs["Authorization"] ?? "";
        if (url === "/api/launcher/bootstrap") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ sessionBearer: activeBearerB, expiresAt: Date.now() + 60_000 }),
          };
        }
        if (url === "/api/launcher/sessions") {
          sessionsAttempts += 1;
          if (sessionsAttempts === 2) {
            // Manual refresh already in flight with bearer_b1 before rotation starts
            sawFirstSessionsInFlight = true;
            await staleSessionsHold;
          }
        }
        if (url === "/api/launcher/refresh") {
          if (auth !== `Bearer ${activeBearerB}`) {
            return { ok: false, status: 401, json: async () => ({ error: "unauthorized" }) };
          }
          activeBearerB = "bearer_b2";
          await refreshHoldB;
          return {
            ok: true,
            status: 200,
            json: async () => ({ sessionBearer: activeBearerB, expiresAt: Date.now() + 900_000 }),
          };
        }
        if (auth !== `Bearer ${activeBearerB}`) {
          return { ok: false, status: 401, json: async () => ({ error: "unauthorized" }) };
        }
        if (url === "/api/launcher/active") return { ok: true, status: 200, json: async () => ({ active: false }) };
        if (url === "/api/launcher/consents") return { ok: true, status: 200, json: async () => ({ consents: [] }) };
        if (url === "/api/launcher/sessions") {
          return { ok: true, status: 200, json: async () => ({ sessions: [] }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 30));
    expect(hB.api.getState().authState).toBe("ready");

    // 1. Start manual fetchSessions() with bearer_b1 (paused mid-flight)
    const manualFetchPromise = hB.api.fetchSessions();
    await new Promise((r) => setTimeout(r, 10));
    expect(sawFirstSessionsInFlight).toBe(true);

    // 2. Start bearer rotation (server rotates activeBearerB -> bearer_b2, response held)
    const refreshBPromise = hB.api.maybeRefreshBearer();
    await new Promise((r) => setTimeout(r, 10));

    // 3. Stale manual fetchSessions() receives 401 WHILE refresh is still in flight
    releaseStaleSessions();
    await new Promise((r) => setTimeout(r, 15));
    expect(hB.api.getState().authState).toBe("ready");

    // 4. Refresh completes with bearer_b2; stale request retries with bearer_b2 and succeeds
    releaseRefreshB();
    const [manualOk] = await Promise.all([manualFetchPromise, refreshBPromise]);
    expect(manualOk).toBe(true);
    expect(hB.api.getState().authState).toBe("ready");
    expect(hB.api.getState().sessionBearer).toBe("bearer_b2");
    expect(sessionsAttempts).toBe(3);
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
          const afterMatch = /afterSeq=(\d+)/.exec(url);
          const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
          const allEvents = serverWidened
            ? [
                // Older revision of sub_1 (seq 2) must NOT overwrite latest revision (seq 5)
                {
                  id: "sub_1",
                  seq: 2,
                  kind: "subagent_summary",
                  ts: 200,
                  payload: {
                    parentEventId: "root_sub_1",
                    childId: "child_sub_1",
                    title: "old rev",
                    status: "running",
                    touchedFiles: [],
                    logsHidden: true,
                  },
                  redactions: [],
                },
                // Latest revision of sub_1 (seq 5) now has widened transcript + updated redactions
                {
                  id: "sub_1",
                  seq: 5,
                  kind: "subagent_summary",
                  ts: 500,
                  payload: {
                    parentEventId: "root_sub_1",
                    childId: "child_sub_1",
                    title: "Worker",
                    status: "done",
                    touchedFiles: [],
                    logsHidden: false,
                    transcript: "Full approved transcript",
                  },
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
                    speaker: { name: "Assistant", kind: "agent" },
                    text: "Screenshot",
                    attachments: [
                      {
                        id: "att_1",
                        name: "shot.png",
                        mimeType: "image/png",
                        kind: "image",
                        shared: true,
                        url: "/api/stream/attachments/att_1",
                      },
                    ],
                  },
                  redactions: [],
                },
                // No-id event at seq 7 with updated payload
                {
                  seq: 7,
                  kind: "activity",
                  ts: 700,
                  payload: {
                    toolName: "bash",
                    summary: "Updated no-id summary",
                    detail: "revealed",
                    suppressedFields: [],
                  },
                  redactions: [{ kind: "env", count: 2 }],
                },
              ]
            : [];
          const events = allEvents.filter((e) => e.seq > afterSeq);
          const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
          return { ok: true, status: 200, json: async () => ({ events, nextCursor }) };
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
        payload: {
          parentEventId: "root_sub_1",
          childId: "child_sub_1",
          title: "Worker",
          status: "running",
          touchedFiles: [],
          logsHidden: true,
        },
        redactions: [],
      }),
    ).toBe(true);
    expect(
      h.api.addEventDedup({
        id: "chat_att",
        seq: 6,
        kind: "chat",
        ts: 600,
        payload: {
          role: "assistant",
          speaker: { name: "Assistant", kind: "agent" },
          text: "Screenshot",
          attachments: [
            { id: "att_1", name: "shot.png", mimeType: "image/png", kind: "image", shared: false },
          ],
        },
        redactions: [],
      }),
    ).toBe(true);
    expect(
      h.api.addEventDedup({
        seq: 7,
        kind: "activity",
        ts: 700,
        payload: { toolName: "bash", summary: "Initial no-id summary", suppressedFields: [] },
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
        payload: {
          parentEventId: "root_sub_1",
          childId: "child_sub_1",
          title: "Should be ignored on normal dedup",
          status: "done",
          touchedFiles: [],
          logsHidden: true,
        },
        redactions: [],
      }),
    ).toBe(false);
    expect(
      h.api.addEventDedup({
        seq: 7,
        kind: "activity",
        ts: 700,
        payload: { toolName: "bash", summary: "Should be ignored on normal dedup", suppressedFields: [] },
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

  test("Astra 3: disclosure resync fails closed when a backlog page fails after page 1 succeeds and commits only after a complete authorized snapshot", async () => {
    const page1Events = Array.from({ length: 500 }, (_, idx) => ({
      id: `p1_${idx + 1}`,
      seq: idx + 1,
      kind: "activity",
      ts: 1000 + idx,
      payload: { toolName: "bash", summary: `Page 1 step ${idx + 1}`, suppressedFields: ["rawStdout"] },
      redactions: { count: 0, categories: [] },
    }));

    const page2Sanitized = [
      {
        id: "p2_raw_act",
        seq: 501,
        kind: "activity",
        ts: 2501,
        payload: { toolName: "bash", summary: "Ran tests", suppressedFields: ["rawStdout", "rawFileContent"] },
        redactions: { count: 0, categories: [] },
      },
      {
        id: "p2_raw_fc",
        seq: 502,
        kind: "file_change",
        ts: 2502,
        payload: { filePath: "src/app.ts", changeType: "modify", diffSummary: "+1 -0", suppressedFields: ["rawFileContent"] },
        redactions: { count: 0, categories: [] },
      },
      {
        id: "p2_sub",
        seq: 503,
        kind: "subagent_summary",
        ts: 2503,
        payload: { parentEventId: "root_p2", childId: "c1", title: "Sub", status: "done", touchedFiles: [], logsHidden: true },
        redactions: { count: 0, categories: [] },
      },
      {
        id: "p2_chat_att",
        seq: 504,
        kind: "chat",
        ts: 2504,
        payload: {
          role: "assistant",
          speaker: { name: "Assistant", kind: "agent" },
          text: "Attached file",
          attachments: [{ id: "att_rev", name: "shot.png", mimeType: "image/png", kind: "image", shared: false }],
        },
        redactions: { count: 0, categories: [] },
      },
    ];

    let failPage2 = true;
    const h = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false, includeRawFileContent: false, includeSubagentLogs: false },
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: ["src/app.ts"],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          if (url.includes("afterSeq=0")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({ events: page1Events, nextCursor: 500, disclosureLevel: "activity_plus_chat" }),
            };
          }
          if (url.includes("afterSeq=500")) {
            if (failPage2) {
              return { ok: false, status: 503, json: async () => ({ error: "temporary_unavailable" }) };
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({ events: page2Sanitized, nextCursor: 504, disclosureLevel: "activity_plus_chat" }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({ events: [], nextCursor: 504, disclosureLevel: "activity_plus_chat" }),
          };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });

    h.api.setGuestAuth("g_astra3", "tok_astra3");
    h.api.setDisclosureLevel("activity_plus_chat");

    // Seed previously cached events including raw output / transcripts / attachment URLs on page 2 (seq 501..504)
    expect(
      h.api.addEventDedup({
        id: "p2_raw_act",
        seq: 501,
        kind: "activity",
        ts: 2501,
        payload: {
          toolName: "bash",
          summary: "Ran tests",
          rawStdout: "SYNTHETIC_REVOKED_RAW_STDOUT",
          rawFileContent: "SYNTHETIC_REVOKED_RAW_FILE",
          suppressedFields: [],
        },
        redactions: { count: 0, categories: [] },
      }),
    ).toBe(true);
    expect(
      h.api.addEventDedup({
        id: "p2_raw_fc",
        seq: 502,
        kind: "file_change",
        ts: 2502,
        payload: {
          filePath: "src/app.ts",
          changeType: "modify",
          rawFileContent: "SYNTHETIC_REVOKED_FC_CONTENT",
          suppressedFields: [],
        },
        redactions: { count: 0, categories: [] },
      }),
    ).toBe(true);
    expect(
      h.api.addEventDedup({
        id: "p2_sub",
        seq: 503,
        kind: "subagent_summary",
        ts: 2503,
        payload: {
          parentEventId: "root_p2",
          childId: "c1",
          title: "Sub",
          status: "done",
          touchedFiles: [],
          logsHidden: false,
          transcript: "SYNTHETIC_REVOKED_TRANSCRIPT",
          toolLog: "SYNTHETIC_REVOKED_TOOLLOG",
        },
        redactions: { count: 0, categories: [] },
      }),
    ).toBe(true);
    expect(
      h.api.addEventDedup({
        id: "p2_chat_att",
        seq: 504,
        kind: "chat",
        ts: 2504,
        payload: {
          role: "assistant",
          speaker: { name: "Assistant", kind: "agent" },
          text: "Attached file",
          attachments: [
            {
              id: "att_rev",
              name: "shot.png",
              mimeType: "image/png",
              kind: "image",
              shared: true,
              url: "/api/stream/attachments/att_rev",
            },
          ],
        },
        redactions: { count: 0, categories: [] },
      }),
    ).toBe(true);

    // Direct pruneClientStateForDisclosure with stripRevocable also clears revocable fields fail-closed
    h.api.pruneClientStateForDisclosure("activity_plus_chat", { stripRevocable: true });
    const stripped = h.api.getState().received;
    expect((stripped.find((e) => e.id === "p2_raw_act")!.payload as Record<string, unknown>).rawStdout).toBeUndefined();
    expect((stripped.find((e) => e.id === "p2_raw_act")!.payload as Record<string, unknown>).rawFileContent).toBeUndefined();
    expect((stripped.find((e) => e.id === "p2_raw_fc")!.payload as Record<string, unknown>).rawFileContent).toBeUndefined();
    expect((stripped.find((e) => e.id === "p2_sub")!.payload as Record<string, unknown>).transcript).toBeUndefined();
    expect((stripped.find((e) => e.id === "p2_sub")!.payload as Record<string, unknown>).toolLog).toBeUndefined();
    expect(
      ((stripped.find((e) => e.id === "p2_chat_att")!.payload as { attachments: Array<Record<string, unknown>> }).attachments[0]!).url,
    ).toBeUndefined();

    // Re-seed cached raw payloads so we test resyncAfterDisclosureChange end-to-end when page 2 fails
    expect(
      h.api.addEventDedup(
        {
          id: "p2_raw_act",
          seq: 501,
          kind: "activity",
          ts: 2501,
          payload: {
            toolName: "bash",
            summary: "Ran tests",
            rawStdout: "SYNTHETIC_REVOKED_RAW_STDOUT",
            rawFileContent: "SYNTHETIC_REVOKED_RAW_FILE",
            suppressedFields: [],
          },
          redactions: { count: 0, categories: [] },
        },
        null,
        { replaceSameSeq: true },
      ),
    ).toBe(true);

    h.scheduledTimeouts.length = 0;

    // Resync where page 1 (500 events) succeeds and page 2 fails (503)
    await h.api.resyncAfterDisclosureChange();

    // Fail-closed: cached payloads AND partial page-1 snapshot are NOT retained/committed
    expect(h.api.getState().received.length).toBe(0);
    expect(h.api.getState().disclosureResyncPending).toBe(true);
    expect(h.getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_REVOKED_RAW_STDOUT");
    expect(h.getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_REVOKED_TRANSCRIPT");

    // Verify fetchAuthorizedBacklog explicitly reports failure (complete: false, failed: true)
    const directRes = await h.api.fetchAuthorizedBacklog(h.api.getState().syncEpoch, {
      rebuildSnapshot: true,
      replaceSameSeq: true,
    });
    expect(directRes.aborted).toBe(false);
    expect(directRes.complete).toBe(false);
    expect(directRes.failed).toBe(true);
    expect(h.api.getState().received.length).toBe(0);

    // Retry timeout was scheduled (300ms bounded exponential backoff); once page 2 recovers, full authorized snapshot commits cleanly
    const retryTimer = h.scheduledTimeouts.find((t) => !t.cleared && t.ms === 300);
    expect(retryTimer).toBeDefined();
    failPage2 = false;
    retryTimer!.fn();
    await new Promise((r) => setTimeout(r, 30));

    expect(h.api.getState().disclosureResyncPending).toBe(false);
    expect(h.api.getState().received.length).toBe(504);
    const refreshedAct = h.api.getState().received.find((e) => e.id === "p2_raw_act")!;
    expect((refreshedAct.payload as Record<string, unknown>).rawStdout).toBeUndefined();
    expect((refreshedAct.payload as Record<string, unknown>).rawFileContent).toBeUndefined();
    const refreshedSub = h.api.getState().received.find((e) => e.id === "p2_sub")!;
    expect((refreshedSub.payload as Record<string, unknown>).transcript).toBeUndefined();
    expect((refreshedSub.payload as Record<string, unknown>).toolLog).toBeUndefined();
    const refreshedChat = h.api.getState().received.find((e) => e.id === "p2_chat_att")!;
    expect(
      ((refreshedChat.payload as { attachments: Array<Record<string, unknown>> }).attachments[0]!).url,
    ).toBeUndefined();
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

    // Step 1: 503 -> schedules 2000ms retry (fetch timeout timer cleaned up)
    await h2.api.pollApproval();
    const activeAfter503 = h2.scheduledTimeouts.filter((t) => !t.cleared);
    expect(activeAfter503.length).toBe(1);
    expect(activeAfter503[0]!.ms).toBe(2000);
    expect(h2.api.getState().liveStarted).toBe(false);

    // Step 2: network error -> supersedes prior retry and schedules fresh 2000ms retry
    await h2.api.pollApproval();
    const activeAfterErr = h2.scheduledTimeouts.filter((t) => !t.cleared);
    expect(activeAfterErr.length).toBe(1);
    expect(activeAfterErr[0]!.ms).toBe(2000);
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
      expect(hTerm.scheduledTimeouts.filter((t) => !t.cleared).length).toBe(0);
    }
  });

  test("Bug 6D: pollApproval aborts and retries on stalled headers or stalled JSON body, then enters live on approval without stale retries", async () => {
    // Case 1: Stalled headers (fetch() never resolves even if it ignores AbortSignal)
    let hdrStep = 0;
    let firstHdrSignal: AbortSignal | undefined;
    const hHdr = createGuestHarness({
      fetchImpl: async (url, init) => {
        if (url === "/api/knock/g_hdr/status") {
          hdrStep += 1;
          if (hdrStep === 1) {
            firstHdrSignal = init?.signal ?? undefined;
            return await new Promise<never>(() => {});
          }
          return { ok: true, status: 200, json: async () => ({ state: "approved", streamState: "active" }) };
        }
        return { ok: true, status: 200, json: async () => ({ state: "active", events: [], nextCursor: 0 }) };
      },
    });
    hHdr.api.setGuestAuth("g_hdr", "t_hdr");
    hHdr.getEl("btn-knock").disabled = true;

    const hdrPoll1 = hHdr.api.pollApproval();
    await Promise.resolve();
    const hdrTimeout = hHdr.scheduledTimeouts.find((t) => !t.cleared && t.ms === 10000);
    expect(hdrTimeout).toBeDefined();
    expect(firstHdrSignal?.aborted).toBe(false);

    // Firing the 10s deadline aborts fetch, cleans up, and schedules a 2000ms retry
    hdrTimeout!.fn();
    await hdrPoll1;
    expect(firstHdrSignal?.aborted).toBe(true);
    expect(hHdr.api.getState().liveStarted).toBe(false);
    const hdrRetry = hHdr.scheduledTimeouts.find((t) => !t.cleared && t.ms === 2000);
    expect(hdrRetry).toBeDefined();

    // Retry observes host approval and transitions guest into live view
    hdrRetry!.fn();
    await new Promise((r) => setTimeout(r, 20));
    expect(hdrStep).toBe(2);
    expect(hHdr.api.getState().liveStarted).toBe(true);

    // Case 2: Stalled body (fetch() sends 200 headers promptly, then res.json() stalls forever)
    let bodyStep = 0;
    let firstBodySignal: AbortSignal | undefined;
    let bodyJsonCalled = false;
    const hBody = createGuestHarness({
      fetchImpl: async (url, init) => {
        if (url === "/api/knock/g_body/status") {
          bodyStep += 1;
          if (bodyStep === 1) {
            firstBodySignal = init?.signal ?? undefined;
            return {
              ok: true,
              status: 200,
              json: () => {
                bodyJsonCalled = true;
                return new Promise<never>(() => {});
              },
            };
          }
          return { ok: true, status: 200, json: async () => ({ state: "approved", streamState: "active" }) };
        }
        return { ok: true, status: 200, json: async () => ({ state: "active", events: [], nextCursor: 0 }) };
      },
    });
    hBody.api.setGuestAuth("g_body", "t_body");
    hBody.getEl("btn-knock").disabled = true;

    const bodyPoll1 = hBody.api.pollApproval();
    await Promise.resolve();
    await Promise.resolve();
    expect(bodyJsonCalled).toBe(true);
    const bodyTimeout = hBody.scheduledTimeouts.find((t) => !t.cleared && t.ms === 10000);
    expect(bodyTimeout).toBeDefined();
    expect(firstBodySignal?.aborted).toBe(false);

    // Firing the 10s deadline aborts the stalled body read and schedules a 2000ms retry
    bodyTimeout!.fn();
    await bodyPoll1;
    expect(firstBodySignal?.aborted).toBe(true);
    expect(hBody.api.getState().liveStarted).toBe(false);
    const bodyRetry = hBody.scheduledTimeouts.find((t) => !t.cleared && t.ms === 2000);
    expect(bodyRetry).toBeDefined();

    bodyRetry!.fn();
    await new Promise((r) => setTimeout(r, 20));
    expect(bodyStep).toBe(2);
    expect(hBody.api.getState().liveStarted).toBe(true);

    // Case 3: Stale poll does NOT schedule a retry if guestId changes while body is stalled
    let oldBodySignal: AbortSignal | undefined;
    const hGuestChange = createGuestHarness({
      fetchImpl: async (url, init) => {
        if (url === "/api/knock/g_old/status") {
          oldBodySignal = init?.signal ?? undefined;
          return { ok: true, status: 200, json: () => new Promise<never>(() => {}) };
        }
        return { ok: true, status: 200, json: async () => ({ state: "pending", streamState: "active" }) };
      },
    });
    hGuestChange.api.setGuestAuth("g_old", "t_old");
    const stalePoll = hGuestChange.api.pollApproval();
    await Promise.resolve();
    await Promise.resolve();
    const staleTimeout = hGuestChange.scheduledTimeouts.find((t) => !t.cleared && t.ms === 10000);
    expect(staleTimeout).toBeDefined();

    // Switch guest identity before the old poll times out
    hGuestChange.api.setGuestAuth("g_new", "t_new");
    staleTimeout!.fn();
    await stalePoll;
    expect(oldBodySignal?.aborted).toBe(true);
    expect(hGuestChange.scheduledTimeouts.filter((t) => !t.cleared && t !== staleTimeout)).toHaveLength(0);
    expect(hGuestChange.scheduledTimeouts.filter((t) => t.ms === 1000 || t.ms === 2000)).toHaveLength(0);

    // Case 4: Superseded poll is aborted immediately and does not schedule a stale retry or clobber the newer poll
    let supStep = 0;
    let supSignal1: AbortSignal | undefined;
    let supSignal2: AbortSignal | undefined;
    const hSup = createGuestHarness({
      fetchImpl: async (url, init) => {
        if (url === "/api/knock/g_sup/status") {
          supStep += 1;
          if (supStep === 1) {
            supSignal1 = init?.signal ?? undefined;
            return await new Promise<never>(() => {});
          }
          supSignal2 = init?.signal ?? undefined;
          return { ok: true, status: 200, json: async () => ({ state: "approved", streamState: "active" }) };
        }
        return { ok: true, status: 200, json: async () => ({ state: "active", events: [], nextCursor: 0 }) };
      },
    });
    hSup.api.setGuestAuth("g_sup", "t_sup");
    const supPoll1 = hSup.api.pollApproval();
    await Promise.resolve();
    expect(supSignal1?.aborted).toBe(false);

    // Starting poll 2 cancels poll 1; poll 2 succeeds and enters live without any dangling retry timers
    const supPoll2 = hSup.api.pollApproval();
    await Promise.all([supPoll1, supPoll2]);
    expect(supSignal1?.aborted).toBe(true);
    expect(supSignal2?.aborted).toBe(false);
    expect(hSup.api.getState().liveStarted).toBe(true);
    expect(hSup.scheduledTimeouts.filter((t) => !t.cleared && (t.ms === 1000 || t.ms === 2000))).toHaveLength(0);

    // Case 5: Cancelling via pagehide aborts an in-flight approval poll and schedules no retry
    let cancelSignal: AbortSignal | undefined;
    const hCancel = createGuestHarness({
      fetchImpl: async (_url, init) => {
        cancelSignal = init?.signal ?? undefined;
        return await new Promise<never>(() => {});
      },
    });
    hCancel.api.setGuestAuth("g_cancel", "t_cancel");
    const cancelPoll = hCancel.api.pollApproval();
    await Promise.resolve();
    expect(cancelSignal?.aborted).toBe(false);
    hCancel.dispatchWinEvent("pagehide");
    await cancelPoll;
    expect(cancelSignal?.aborted).toBe(true);
    expect(hCancel.scheduledTimeouts.filter((t) => !t.cleared)).toHaveLength(0);
  });

  test("Bug 6E: approval polling resumes cleanly after bfcache pageshow without spurious or duplicate polls", async () => {
    // Case 1: Guest knocks -> pagehide cancels in-flight poll -> host approves while away ->
    // pageshow ({ persisted: true }) resumes a single poll -> guest enters live!
    let statusCalls1 = 0;
    let firstPollSignal: AbortSignal | undefined;
    let hostApproved1 = false;
    const h1 = createGuestHarness({
      fetchImpl: async (url, init) => {
        if (url === "/api/knock") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ guestId: "g_bf1", guestToken: "t_bf1", state: "pending" }),
          };
        }
        if (url === "/api/knock/g_bf1/status") {
          statusCalls1 += 1;
          if (statusCalls1 === 1) {
            firstPollSignal = init?.signal ?? undefined;
            return await new Promise<never>(() => {});
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: hostApproved1 ? "approved" : "pending",
              streamState: "active",
            }),
          };
        }
        return { ok: true, status: 200, json: async () => ({ state: "active", events: [], nextCursor: 0 }) };
      },
    });

    const entered1 = await h1.api.sendKnock("GuestBF1");
    expect(entered1).toBe(false);
    expect(h1.getEl("btn-knock").disabled).toBe(true);
    expect(statusCalls1).toBe(1);
    expect(firstPollSignal?.aborted).toBe(false);
    expect(h1.api.getState().liveStarted).toBe(false);

    // pagehide cancels active poll and clears timers
    h1.dispatchWinEvent("pagehide", { persisted: true });
    await Promise.resolve();
    await Promise.resolve();
    expect(firstPollSignal?.aborted).toBe(true);
    expect(h1.scheduledTimeouts.filter((t) => !t.cleared)).toHaveLength(0);

    // Host approves while guest page is in bfcache
    hostApproved1 = true;

    // pageshow ({ persisted: true }) resumes a single poll and enters live
    h1.dispatchWinEvent("pageshow", { persisted: true });
    await new Promise((r) => setTimeout(r, 20));
    expect(statusCalls1).toBe(2);
    expect(h1.api.getState().liveStarted).toBe(true);
    expect(h1.getEl("knock-view").classList.contains("hidden")).toBe(true);
    expect(h1.getEl("live-view").classList.contains("hidden")).toBe(false);

    // Subsequent pageshow ({ persisted: true }) while live must NOT trigger spurious approval status polls
    h1.dispatchWinEvent("pageshow", { persisted: true });
    await new Promise((r) => setTimeout(r, 20));
    expect(statusCalls1).toBe(2);

    // Case 2: Repeated pagehide -> pageshow cycles (starting while waiting on retry timer,
    // plus duplicate pageshow without intervening pagehide) spawn no duplicate polls and recover cleanly
    let statusCalls2 = 0;
    let hostApproved2 = false;
    const h2 = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/knock") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ guestId: "g_bf2", guestToken: "t_bf2", state: "pending" }),
          };
        }
        if (url === "/api/knock/g_bf2/status") {
          statusCalls2 += 1;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: hostApproved2 ? "approved" : "pending",
              streamState: "active",
            }),
          };
        }
        return { ok: true, status: 200, json: async () => ({ state: "active", events: [], nextCursor: 0 }) };
      },
    });

    await h2.api.sendKnock("GuestBF2");
    await new Promise((r) => setTimeout(r, 20));
    // Initial poll returned pending and armed the 1000ms retry timer
    expect(statusCalls2).toBe(1);
    expect(h2.scheduledTimeouts.filter((t) => !t.cleared && t.ms === 1000)).toHaveLength(1);

    // Cycle 1: pagehide (without persisted field) cancels retry timer; duplicate pagehide preserves suspension
    h2.dispatchWinEvent("pagehide");
    h2.dispatchWinEvent("pagehide");
    expect(h2.scheduledTimeouts.filter((t) => !t.cleared)).toHaveLength(0);

    // pageshow ({ persisted: false }) does NOT resume
    h2.dispatchWinEvent("pageshow", { persisted: false });
    await new Promise((r) => setTimeout(r, 20));
    expect(statusCalls2).toBe(1);

    // pageshow ({ persisted: true }) resumes exactly one poll (still pending), duplicate pageshow is a no-op
    h2.dispatchWinEvent("pageshow", { persisted: true });
    h2.dispatchWinEvent("pageshow", { persisted: true });
    await new Promise((r) => setTimeout(r, 20));
    expect(statusCalls2).toBe(2);
    expect(h2.api.getState().liveStarted).toBe(false);
    expect(h2.scheduledTimeouts.filter((t) => !t.cleared && t.ms === 1000)).toHaveLength(1);

    // Cycle 2: pagehide -> host approves -> pageshow ({ persisted: true }) -> enters live
    h2.dispatchWinEvent("pagehide", { persisted: true });
    expect(h2.scheduledTimeouts.filter((t) => !t.cleared)).toHaveLength(0);
    hostApproved2 = true;
    h2.dispatchWinEvent("pageshow", { persisted: true });
    await new Promise((r) => setTimeout(r, 20));
    expect(statusCalls2).toBe(3);
    expect(h2.api.getState().liveStarted).toBe(true);

    // Case 3: Real-browser beforeunload -> pagehide ({ persisted: true }) -> pageshow ({ persisted: true }) resumes
    // beforeunload alone does NOT abort pending approval polling; pagehide handles teardown and bfcache suspension.
    let statusCalls3 = 0;
    let hostApproved3 = false;
    let sig3: AbortSignal | undefined;
    const h3 = createGuestHarness({
      fetchImpl: async (url, init) => {
        if (url === "/api/knock") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ guestId: "g_bf3", guestToken: "t_bf3", state: "pending" }),
          };
        }
        if (url === "/api/knock/g_bf3/status") {
          statusCalls3 += 1;
          if (statusCalls3 === 1) {
            sig3 = init?.signal ?? undefined;
            return await new Promise<never>(() => {});
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({ state: hostApproved3 ? "approved" : "pending", streamState: "active" }),
          };
        }
        return { ok: true, status: 200, json: async () => ({ state: "active", events: [], nextCursor: 0 }) };
      },
    });
    await h3.api.sendKnock("GuestBF3");
    expect(statusCalls3).toBe(1);
    h3.dispatchWinEvent("beforeunload");
    await Promise.resolve();
    await Promise.resolve();
    expect(sig3?.aborted).toBe(false);
    h3.dispatchWinEvent("pagehide", { persisted: true });
    await Promise.resolve();
    await Promise.resolve();
    expect(sig3?.aborted).toBe(true);
    expect(h3.scheduledTimeouts.filter((t) => !t.cleared)).toHaveLength(0);
    hostApproved3 = true;
    h3.dispatchWinEvent("pageshow", { persisted: true });
    await new Promise((r) => setTimeout(r, 20));
    expect(statusCalls3).toBe(2);
    expect(h3.api.getState().liveStarted).toBe(true);

    // Case 4: Non-persisted teardown (pagehide { persisted: false }, with or without preceding beforeunload)
    // stops cleanly and does NOT resume on a subsequent pageshow ({ persisted: true })
    for (const teardown of ["pagehide_non_persisted", "beforeunload_then_pagehide_non_persisted"] as const) {
      let statusCallsTd = 0;
      let sigTd: AbortSignal | undefined;
      const hTd = createGuestHarness({
        fetchImpl: async (url, init) => {
          if (url === "/api/knock") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ guestId: "g_td", guestToken: "t_td", state: "pending" }),
            };
          }
          if (url === "/api/knock/g_td/status") {
            statusCallsTd += 1;
            sigTd = init?.signal ?? undefined;
            return await new Promise<never>(() => {});
          }
          return { ok: true, status: 200, json: async () => ({ state: "active", events: [], nextCursor: 0 }) };
        },
      });
      await hTd.api.sendKnock("GuestTD");
      expect(statusCallsTd).toBe(1);
      if (teardown === "beforeunload_then_pagehide_non_persisted") {
        hTd.dispatchWinEvent("beforeunload");
        expect(sigTd?.aborted).toBe(false);
      }
      hTd.dispatchWinEvent("pagehide", { persisted: false });
      await Promise.resolve();
      await Promise.resolve();
      expect(sigTd?.aborted).toBe(true);
      expect(hTd.scheduledTimeouts.filter((t) => !t.cleared)).toHaveLength(0);

      hTd.dispatchWinEvent("pageshow", { persisted: true });
      await new Promise((r) => setTimeout(r, 20));
      expect(statusCallsTd).toBe(1);
      expect(hTd.api.getState().liveStarted).toBe(false);
    }

    // Case 5: pageshow ({ persisted: true }) when NO approval was pending (never knocked, denied, 403, or guestId changed)
    // does NOT trigger spurious polls
    {
      // 5A: Never knocked
      let calls = 0;
      const hNoKnock = createGuestHarness({
        fetchImpl: async (url) => {
          if (url.includes("/api/knock/")) calls += 1;
          return { ok: true, status: 200, json: async () => ({ state: "pending", streamState: "active" }) };
        },
      });
      hNoKnock.dispatchWinEvent("pagehide", { persisted: true });
      hNoKnock.dispatchWinEvent("pageshow", { persisted: true });
      await new Promise((r) => setTimeout(r, 20));
      expect(calls).toBe(0);

      // 5B: Approval denied before pagehide
      let deniedCalls = 0;
      const hDenied = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/knock") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ guestId: "g_den", guestToken: "t_den", state: "pending" }),
            };
          }
          if (url === "/api/knock/g_den/status") {
            deniedCalls += 1;
            return { ok: true, status: 200, json: async () => ({ state: "denied", streamState: "active" }) };
          }
          return { ok: true, status: 200, json: async () => ({ state: "active", events: [], nextCursor: 0 }) };
        },
      });
      await hDenied.api.sendKnock("GuestDenied");
      await new Promise((r) => setTimeout(r, 20));
      expect(deniedCalls).toBe(1);
      hDenied.dispatchWinEvent("pagehide", { persisted: true });
      hDenied.dispatchWinEvent("pageshow", { persisted: true });
      await new Promise((r) => setTimeout(r, 20));
      expect(deniedCalls).toBe(1);
      expect(hDenied.api.getState().liveStarted).toBe(false);

      // 5C: Terminal 403 before pagehide
      let forbiddenCalls = 0;
      const h403 = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/knock") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ guestId: "g_403", guestToken: "t_403", state: "pending" }),
            };
          }
          if (url === "/api/knock/g_403/status") {
            forbiddenCalls += 1;
            return { ok: false, status: 403, json: async () => ({ error: "forbidden" }) };
          }
          return { ok: true, status: 200, json: async () => ({ state: "active", events: [], nextCursor: 0 }) };
        },
      });
      await h403.api.sendKnock("Guest403");
      await new Promise((r) => setTimeout(r, 20));
      expect(forbiddenCalls).toBe(1);
      expect(h403.getEl("btn-knock").disabled).toBe(false);
      h403.dispatchWinEvent("pagehide", { persisted: true });
      h403.dispatchWinEvent("pageshow", { persisted: true });
      await new Promise((r) => setTimeout(r, 20));
      expect(forbiddenCalls).toBe(1);

      // 5D: guestId changes between pagehide and pageshow
      let changedCalls = 0;
      const hChanged = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/knock") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ guestId: "g_orig", guestToken: "t_orig", state: "pending" }),
            };
          }
          if (url.includes("/api/knock/")) {
            changedCalls += 1;
            return await new Promise<never>(() => {});
          }
          return { ok: true, status: 200, json: async () => ({ state: "active", events: [], nextCursor: 0 }) };
        },
      });
      await hChanged.api.sendKnock("GuestChanged");
      expect(changedCalls).toBe(1);
      hChanged.dispatchWinEvent("pagehide", { persisted: true });
      hChanged.api.setGuestAuth("g_other", "t_other");
      hChanged.dispatchWinEvent("pageshow", { persisted: true });
      await new Promise((r) => setTimeout(r, 20));
      expect(changedCalls).toBe(1);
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
    // Whitespace-only headings preserve exact base regex semantics while remaining O(n)
    expect(renderSafeMarkdown("#   ")).toBe('<div class="md-body"><h1> </h1></div>');
    expect(renderSafeMarkdown("##  ")).toBe('<div class="md-body"><h2> </h2></div>');
    expect(renderSafeMarkdown("#   \t ")).toBe('<div class="md-body"><h1> </h1></div>');
    expect(renderSafeMarkdown("  ##  \t")).toBe('<div class="md-body"><h2>\t</h2></div>');
    // Single trailing whitespace after hashes did not match base regex (.+? requires >= 1 char after [ \t]+)
    expect(renderSafeMarkdown("# ")).toBe('<div class="md-body"><p># </p></div>');
    expect(renderSafeMarkdown("## ")).toBe('<div class="md-body"><p>## </p></div>');
    // Unicode line separators (U+2028 / U+2029) are excluded by JS RegExp `.` and must render as paragraphs, not headings
    expect(renderSafeMarkdown("# first\u2028second")).toBe('<div class="md-body"><p># first\u2028second</p></div>');
    expect(renderSafeMarkdown("# first\u2029second")).toBe('<div class="md-body"><p># first\u2029second</p></div>');
    expect(renderSafeMarkdown("## \u2028")).toBe('<div class="md-body"><p>## \u2028</p></div>');
    expect(renderSafeMarkdown("### title\u2029###")).toBe('<div class="md-body"><p>### title\u2029###</p></div>');
    const headingSpacesAdversarial = "#" + " ".repeat(99995);
    const t4 = performance.now();
    const hSpacesOut = renderSafeMarkdown(headingSpacesAdversarial);
    expect(performance.now() - t4).toBeLessThan(150);
    expect(hSpacesOut).toBe('<div class="md-body"><h1> </h1></div>');
    expect(renderSafeMarkdown("####### Not a heading")).not.toContain("<h");
    expect(renderSafeMarkdown("    # Four leading spaces")).not.toContain("<h1>");
    expect(renderSafeMarkdown("```\ncode\n   ```   ")).toContain("code</code></pre>");
    expect(renderSafeMarkdown("```\ncode\n    ```\nstill inside\n```")).toContain("still inside");
  });

  test("Astra Re-review 1: bind response omitting identityHash MUST NOT adopt a rotated pin via start-time cached hashes", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "peekfeed",
      tunnelAvailable: false,
    });

    let sessionsGen = 1;
    let bindOmitIdentity = true;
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
              ambiguousPins: [`pin_a_r${sessionsGen}`, `pin_b_r${sessionsGen}`],
              sessions: [
                {
                  id: "sess_a",
                  pin: `pin_a_r${sessionsGen}`,
                  identityHash: "ident_a_hash",
                  agent: "claude",
                  title: "Alpha",
                  updatedAt: Date.now() - 2000,
                  matchesWorkspace: true,
                },
                {
                  id: "sess_b",
                  pin: `pin_b_r${sessionsGen}`,
                  identityHash: "ident_b_hash",
                  agent: "codex",
                  title: "Beta",
                  updatedAt: Date.now() - 3000,
                  matchesWorkspace: true,
                },
              ],
            }),
          };
        }
        if (url === "/api/launcher/bind") {
          return { ok: true, status: 200, json: async () => ({ nonce: "pf-bind-omit", command: "echo pf-bind-omit" }) };
        }
        if (url === "/api/launcher/bind/pf-bind-omit") {
          return {
            ok: true,
            status: 200,
            json: async () =>
              bindOmitIdentity
                ? { matched: true, status: "matched", pin: "pin_b_r1", id: "sess_b" }
                : { matched: true, status: "matched", pin: "pin_b_r1", id: "sess_b", identityHash: "ident_b_hash" },
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));
    // Start bind while currentSessions has pin_b_r1 -> ident_b_hash
    h.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 25));
    expect(h.api.getState().activeNonce).toBe("pf-bind-omit");

    // Rotate pins to r2 (keeping the same identityHash on sess_b) before bind resolves
    sessionsGen = 2;
    await h.api.fetchSessions();

    // Bind response omits identityHash -> MUST NOT fall back to start-time cached map to adopt pin_b_r2
    await h.api.pollNonceBind();
    expect(h.api.getState().explicitlySelectedKey).toBe("");
    expect(h.api.getState().pinnedSessionKey).toBe("");
    expect(h.api.getState().activeNonce).toBeNull();
    expect(h.getEl("btn-ambiguous-start").disabled).toBe(true);
    expect(h.getEl("nonce-status-text").textContent).toContain("変更または消失");

    // Control: when bind endpoint directly returns non-empty identityHash, rotated pin IS adopted
    bindOmitIdentity = false;
    h.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 25));
    await h.api.pollNonceBind();
    expect(h.api.getState().explicitlySelectedKey).toBe("pin_b_r2");
    expect(h.api.getState().pinnedSessionKey).toBe("pin_b_r2");
  });

  test("Astra Re-review 2: explicit user selection invalidates activeNonce and bindGeneration so in-flight bind poll or post-match refetch cannot overwrite selection", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "peekfeed",
      tunnelAvailable: false,
    });

    // Case A: User selects session A while GET /api/launcher/bind/:nonce is in flight
    let releaseBindPoll!: () => void;
    const bindPollHold = new Promise<void>((r) => {
      releaseBindPoll = r;
    });
    const hA = createPickerHarness({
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
              ambiguousPins: ["pin_a", "pin_b"],
              sessions: [
                { id: "sess_a", pin: "pin_a", identityHash: "ident_a", agent: "claude", title: "Alpha", updatedAt: Date.now() - 1000, matchesWorkspace: true },
                { id: "sess_b", pin: "pin_b", identityHash: "ident_b", agent: "codex", title: "Beta", updatedAt: Date.now() - 2000, matchesWorkspace: true },
              ],
            }),
          };
        }
        if (url === "/api/launcher/bind") {
          return { ok: true, status: 200, json: async () => ({ nonce: "pf-bind-race-a", command: "echo pf-bind-race-a" }) };
        }
        if (url === "/api/launcher/bind/pf-bind-race-a") {
          await bindPollHold;
          return { ok: true, status: 200, json: async () => ({ matched: true, status: "matched", pin: "pin_b", identityHash: "ident_b" }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));
    hA.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 25));
    const genBeforeSelect = hA.api.getState().bindGeneration;
    expect(hA.api.getState().activeNonce).toBe("pf-bind-race-a");

    const inflightPoll = hA.api.pollNonceBind();
    await new Promise((r) => setTimeout(r, 10));

    // User explicitly selects session A while bind poll is in flight
    hA.api.selectCandidateExplicitly("pin_a");
    expect(hA.api.getState().activeNonce).toBeNull();
    expect(hA.api.getState().bindGeneration).toBeGreaterThan(genBeforeSelect);
    expect(hA.api.getState().explicitlySelectedKey).toBe("pin_a");

    // In-flight bind poll now resolves with pin_b -> MUST NOT overwrite user's pin_a
    releaseBindPoll();
    await inflightPoll;
    expect(hA.api.getState().explicitlySelectedKey).toBe("pin_a");
    expect(hA.api.getState().pinnedSessionKey).toBe("pin_a");

    // Case B: User selects session A while post-match fetchSessions() refetch is in flight
    let releaseRefetch!: () => void;
    const refetchHold = new Promise<void>((r) => {
      releaseRefetch = r;
    });
    let sessionFetchCount = 0;
    const hB = createPickerHarness({
      html,
      fetchImpl: async (url) => {
        if (url === "/api/launcher/active") return { ok: true, status: 200, json: async () => ({ active: false }) };
        if (url === "/api/launcher/consents") return { ok: true, status: 200, json: async () => ({ consents: [] }) };
        if (url === "/api/launcher/sessions") {
          sessionFetchCount += 1;
          if (sessionFetchCount === 2) {
            await refetchHold;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                ambiguous: true,
                ambiguousPins: ["pin_a", "pin_c_fresh"],
                sessions: [
                  { id: "sess_a", pin: "pin_a", identityHash: "ident_a", agent: "claude", title: "Alpha", updatedAt: Date.now() - 1000, matchesWorkspace: true },
                  { id: "sess_c", pin: "pin_c_fresh", identityHash: "ident_c", agent: "codex", title: "Charlie", updatedAt: Date.now() - 500, matchesWorkspace: true },
                ],
              }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ambiguous: true,
              ambiguousPins: ["pin_a", "pin_b"],
              sessions: [
                { id: "sess_a", pin: "pin_a", identityHash: "ident_a", agent: "claude", title: "Alpha", updatedAt: Date.now() - 1000, matchesWorkspace: true },
                { id: "sess_b", pin: "pin_b", identityHash: "ident_b", agent: "codex", title: "Beta", updatedAt: Date.now() - 2000, matchesWorkspace: true },
              ],
            }),
          };
        }
        if (url === "/api/launcher/bind") {
          return { ok: true, status: 200, json: async () => ({ nonce: "pf-bind-race-b", command: "echo pf-bind-race-b" }) };
        }
        if (url === "/api/launcher/bind/pf-bind-race-b") {
          return { ok: true, status: 200, json: async () => ({ matched: true, status: "matched", pin: "pin_c_old", identityHash: "ident_c" }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));
    hB.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 25));

    // Poll matches pin_c_old/ident_c (not yet in currentSessions), triggering fetchSessions() #2
    const inflightRefetchPoll = hB.api.pollNonceBind();
    await new Promise((r) => setTimeout(r, 15));
    expect(sessionFetchCount).toBe(2);

    // User explicitly selects session A while the post-match fetchSessions() is in flight
    hB.api.selectCandidateExplicitly("pin_a");
    expect(hB.api.getState().explicitlySelectedKey).toBe("pin_a");

    // Post-match fetchSessions() resolves with pin_c_fresh -> MUST NOT overwrite user's pin_a
    releaseRefetch();
    await inflightRefetchPoll;
    expect(hB.api.getState().explicitlySelectedKey).toBe("pin_a");
    expect(hB.api.getState().pinnedSessionKey).toBe("pin_a");
  });

  test("Astra Re-review 3: same-level disclosure toggle (rawStdout: true -> false) between backlog pages or via status refresh rejects mixed snapshot and resyncs cleanly", async () => {
    // 3A: Real server /api/stream/events includes full disclosure config and incrementing disclosureRevision
    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat", includeRawStdout: true },
    });
    const sidecar = new PeekfeedSidecarServer({ session });
    const { localUrl } = await sidecar.start();
    try {
      const knockRes = await fetch(`${localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "Viewer" }),
      });
      const { guestToken } = (await knockRes.json()) as { guestToken: string };
      const res1 = await fetch(`${localUrl}/api/stream/events?afterSeq=0&limit=50`, {
        headers: { Authorization: `Bearer ${guestToken}` },
      });
      const body1 = (await res1.json()) as { disclosure: Record<string, unknown>; disclosureRevision: number };
      expect(body1.disclosure.includeRawStdout).toBe(true);
      const rev1 = body1.disclosureRevision;

      session.setDisclosure({ includeRawStdout: false });
      const res2 = await fetch(`${localUrl}/api/stream/events?afterSeq=0&limit=50`, {
        headers: { Authorization: `Bearer ${guestToken}` },
      });
      const body2 = (await res2.json()) as { disclosure: Record<string, unknown>; disclosureRevision: number };
      expect(body2.disclosure.level).toBe("activity_plus_chat");
      expect(body2.disclosure.includeRawStdout).toBe(false);
      expect(body2.disclosureRevision).toBeGreaterThan(rev1);
    } finally {
      await sidecar.close();
    }

    // 3B: Same-level toggle (includeRawStdout: true -> false) occurs BETWEEN page 1 and page 2 during resync
    const page1WithRaw = Array.from({ length: 500 }, (_, idx) => ({
      id: `ev_${idx + 1}`,
      seq: idx + 1,
      kind: "activity",
      ts: 1000 + idx,
      payload: { toolName: "bash", summary: `Step ${idx + 1}`, rawStdout: `SYNTHETIC_LEAKED_STDOUT_${idx + 1}`, suppressedFields: [] },
      redactions: { count: 0, categories: [] },
    }));
    const page1Restricted = Array.from({ length: 500 }, (_, idx) => ({
      id: `ev_${idx + 1}`,
      seq: idx + 1,
      kind: "activity",
      ts: 1000 + idx,
      payload: { toolName: "bash", summary: `Step ${idx + 1}`, suppressedFields: ["rawStdout"] },
      redactions: { count: 0, categories: [] },
    }));
    const page2Restricted = [
      {
        id: "ev_501",
        seq: 501,
        kind: "activity",
        ts: 2501,
        payload: { toolName: "bash", summary: "Final step", suppressedFields: ["rawStdout"] },
        redactions: { count: 0, categories: [] },
      },
    ];

    let rawStdoutEnabled = true;
    let rev = 1;
    let page1Requests = 0;

    const h = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              disclosure: { level: "activity_plus_chat", includeRawStdout: rawStdoutEnabled, redactPii: false },
              disclosureRevision: rev,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          if (url.includes("afterSeq=0")) {
            page1Requests += 1;
            const snapRaw = rawStdoutEnabled;
            const snapRev = rev;
            if (page1Requests === 1) {
              // Host disables includeRawStdout at the SAME disclosure level right after page 1 is built!
              rawStdoutEnabled = false;
              rev = 2;
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: snapRaw ? page1WithRaw : page1Restricted,
                nextCursor: 500,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: snapRaw, redactPii: false },
                disclosureRevision: snapRev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          if (url.includes("afterSeq=500")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: page2Restricted,
                nextCursor: 501,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: rawStdoutEnabled, redactPii: false },
                disclosureRevision: rev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: [],
              nextCursor: 501,
              disclosureLevel: "activity_plus_chat",
              disclosure: { level: "activity_plus_chat", includeRawStdout: rawStdoutEnabled, redactPii: false },
              disclosureRevision: rev,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
            }),
          };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });

    h.api.setGuestAuth("g_same_lvl", "tok_same_lvl");
    h.api.setDisclosureLevel("activity_plus_chat");

    await h.api.resyncAfterDisclosureChange();
    await new Promise((r) => setTimeout(r, 30));

    // Must have retried cleanly (2 page-1 fetches), committed 501 events, and zero rawStdout leaked
    expect(page1Requests).toBe(2);
    expect(h.api.getState().disclosureResyncPending).toBe(false);
    expect(h.api.getState().received.length).toBe(501);
    for (const ev of h.api.getState().received) {
      expect((ev.payload as Record<string, unknown>).rawStdout).toBeUndefined();
    }
    expect(h.getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_LEAKED_STDOUT_");

    // 3C: Same-level status refresh (redactPii: false -> true) triggers resync even though level stays "activity_plus_chat"
    let statusRedacted = false;
    let statusRev = 10;
    let resyncEventsFetched = 0;
    const hStatus = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              disclosure: { level: "activity_plus_chat", includeRawStdout: !statusRedacted, redactPii: statusRedacted },
              disclosureRevision: statusRev,
              latestSeq: 1,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          resyncEventsFetched += 1;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: [
                {
                  id: "ev_pii",
                  seq: 1,
                  kind: "activity",
                  ts: 1001,
                  payload: { toolName: "bash", summary: statusRedacted ? "Redacted [EMAIL]" : "Unredacted", suppressedFields: [] },
                  redactions: { count: statusRedacted ? 1 : 0, categories: [] },
                },
              ],
              nextCursor: 1,
              disclosureLevel: "activity_plus_chat",
              disclosure: { level: "activity_plus_chat", includeRawStdout: !statusRedacted, redactPii: statusRedacted },
              disclosureRevision: statusRev,
              latestSeq: 1,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
            }),
          };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });
    hStatus.api.setGuestAuth("g_st", "tok_st");
    await hStatus.api.refreshStatus();
    hStatus.api.addEventDedup({
      id: "ev_pii",
      seq: 1,
      kind: "activity",
      ts: 1001,
      payload: { toolName: "bash", summary: "Unredacted", rawStdout: "SYNTHETIC_RAW_BEFORE_TOGGLE", suppressedFields: [] },
      redactions: { count: 0, categories: [] },
    });
    expect(resyncEventsFetched).toBe(0);

    // Same-level toggle on server -> refreshStatus() MUST detect full signature change and resync
    statusRedacted = true;
    statusRev = 11;
    await hStatus.api.refreshStatus();
    await new Promise((r) => setTimeout(r, 30));

    expect(resyncEventsFetched).toBe(1);
    expect(hStatus.api.getState().disclosureResyncPending).toBe(false);
    const updatedEv = hStatus.api.getState().received.find((e) => e.id === "ev_pii")!;
    expect((updatedEv.payload as Record<string, unknown>).summary).toBe("Redacted [EMAIL]");
    expect((updatedEv.payload as Record<string, unknown>).rawStdout).toBeUndefined();

    // 3D: Even if /api/stream/events omits `disclosure` and `disclosureRevision`, trailing /api/stream/status
    // catches a same-level toggle (rawStdout: true -> false) between page 1 and page 2 before committing!
    let omitRawEnabled = true;
    let omitPage1Count = 0;
    const hOmit = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              disclosure: { level: "activity_plus_chat", includeRawStdout: omitRawEnabled },
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          if (url.includes("afterSeq=0")) {
            omitPage1Count += 1;
            const snapRaw = omitRawEnabled;
            if (omitPage1Count === 1) {
              omitRawEnabled = false;
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: snapRaw ? page1WithRaw : page1Restricted,
                nextCursor: 500,
                disclosureLevel: "activity_plus_chat",
              }),
            };
          }
          if (url.includes("afterSeq=500")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: page2Restricted,
                nextCursor: 501,
                disclosureLevel: "activity_plus_chat",
              }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: [],
              nextCursor: 501,
              disclosureLevel: "activity_plus_chat",
            }),
          };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });
    hOmit.api.setGuestAuth("g_omit", "tok_omit");
    hOmit.api.setDisclosureLevel("activity_plus_chat");
    await hOmit.api.resyncAfterDisclosureChange();
    await new Promise((r) => setTimeout(r, 30));
    expect(omitPage1Count).toBe(2);
    expect(hOmit.api.getState().disclosureResyncPending).toBe(false);
    expect(hOmit.api.getState().received.length).toBe(501);
    for (const ev of hOmit.api.getState().received) {
      expect((ev.payload as Record<string, unknown>).rawStdout).toBeUndefined();
    }
  });

  test("Astra Re-review 4: SSE events arriving while the final backlog page is in flight are buffered and merged atomically without gaps", async () => {
    let releaseFinalPage!: () => void;
    const finalPageHold = new Promise<void>((r) => {
      releaseFinalPage = r;
    });
    let finalPageStarted = false;

    const h = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 3,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          const afterMatch = /afterSeq=(\d+)/.exec(url);
          const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
          finalPageStarted = true;
          await finalPageHold;
          const allEvents = [
            { id: "bk_1", seq: 1, kind: "activity", ts: 1001, payload: { toolName: "bash", summary: "Backlog 1", suppressedFields: [] }, redactions: { count: 0, categories: [] } },
            { id: "bk_2", seq: 2, kind: "activity", ts: 1002, payload: { toolName: "bash", summary: "Backlog 2", suppressedFields: [] }, redactions: { count: 0, categories: [] } },
          ];
          const events = allEvents.filter((e) => e.seq > afterSeq);
          const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events,
              nextCursor,
              disclosureLevel: "activity_plus_chat",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 3,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
            }),
          };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });

    h.api.setGuestAuth("g_sse_buf", "tok_sse_buf");
    h.api.enterLive();
    await new Promise((r) => setTimeout(r, 15));
    const es = h.createdEventSources[0]!;
    const emitSse = (type: string, data: unknown) => {
      const fns = es.listeners.get(type) ?? [];
      for (const fn of fns) fn({ data: JSON.stringify(data) });
    };
    // Confirm SSE disclosure revision 3 (matching real server replaySseBacklog)
    emitSse("disclosure", {
      level: "activity_plus_chat",
      allowedGuestViews: ["all", "chat_only", "activity_only"],
      disclosureRevision: 3,
    });

    // Start resync; hold the final backlog page in flight
    finalPageStarted = false;
    const resyncPromise = h.api.resyncAfterDisclosureChange();
    await new Promise((r) => setTimeout(r, 15));
    expect(finalPageStarted).toBe(true);
    expect(h.api.getState().disclosureResyncPending).toBe(true);

    // While final backlog page (seq 1..2) is in flight:
    // - SSE seq 2 (duplicate <= cursor) arrives -> should not duplicate
    // - SSE seq 3 (> cursor, with rawStdout) arrives -> MUST be buffered, sanitized under target disclosure, and merged on commit
    emitSse("stream_event", {
      id: "bk_2",
      seq: 2,
      kind: "activity",
      ts: 1002,
      payload: { toolName: "bash", summary: "Backlog 2 SSE dup", suppressedFields: [] },
      redactions: { count: 0, categories: [] },
    });
    emitSse("stream_event", {
      id: "live_3",
      seq: 3,
      kind: "activity",
      ts: 1003,
      payload: { toolName: "bash", summary: "Live event during resync", rawStdout: "SYNTHETIC_SHOULD_STRIP", suppressedFields: [] },
      redactions: { count: 0, categories: [] },
    });
    expect(h.api.getState().activeResyncLiveBuffer.length).toBe(2);

    // Release final backlog page -> commits seq 1, 2, AND buffered seq 3 atomically!
    releaseFinalPage();
    await resyncPromise;

    expect(h.api.getState().disclosureResyncPending).toBe(false);
    expect(h.api.getState().activeResyncLiveBuffer.length).toBe(0);
    expect(h.api.getState().received.map((e) => e.id)).toEqual(["bk_1", "bk_2", "live_3"]);
    expect(h.api.getState().maxSeenSeq).toBe(3);
    const live3 = h.api.getState().received.find((e) => e.id === "live_3")!;
    expect((live3.payload as Record<string, unknown>).rawStdout).toBeUndefined();

    // Subsequent SSE seq 4 arrives after commit -> appends cleanly without any gap (1, 2, 3, 4)
    emitSse("stream_event", {
      id: "live_4",
      seq: 4,
      kind: "activity",
      ts: 1004,
      payload: { toolName: "bash", summary: "After commit", suppressedFields: [] },
      redactions: { count: 0, categories: [] },
    });
    expect(h.api.getState().received.map((e) => e.id)).toEqual(["bk_1", "bk_2", "live_3", "live_4"]);
    expect(h.api.getState().maxSeenSeq).toBe(4);

    // 4B: Also verify live SSE event arriving while the final page's eventsRes.json() is pending
    let releaseJsonParse!: () => void;
    const jsonParseHold = new Promise<void>((r) => {
      releaseJsonParse = r;
    });
    let jsonParseStarted = false;
    const hJson = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 4,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          const afterMatch = /afterSeq=(\d+)/.exec(url);
          const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
          return {
            ok: true,
            status: 200,
            json: async () => {
              jsonParseStarted = true;
              await jsonParseHold;
              const allEvents = [
                { id: "jp_1", seq: 1, kind: "activity", ts: 2001, payload: { toolName: "bash", summary: "Backlog 1", suppressedFields: [] }, redactions: { count: 0, categories: [] } },
                { id: "jp_2", seq: 2, kind: "activity", ts: 2002, payload: { toolName: "bash", summary: "Backlog 2", suppressedFields: [] }, redactions: { count: 0, categories: [] } },
              ];
              const events = allEvents.filter((e) => e.seq > afterSeq);
              const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
              return {
                events,
                nextCursor,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 4,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              };
            },
          };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });
    hJson.api.setGuestAuth("g_sse_json", "tok_sse_json");
    hJson.api.enterLive();
    await new Promise((r) => setTimeout(r, 15));
    const esJson = hJson.createdEventSources[0]!;
    const emitSseJson = (type: string, data: unknown) => {
      const fns = esJson.listeners.get(type) ?? [];
      for (const fn of fns) fn({ data: JSON.stringify(data) });
    };
    // Confirm SSE disclosure revision 4 (matching real server replaySseBacklog)
    emitSseJson("disclosure", {
      level: "activity_plus_chat",
      allowedGuestViews: ["all", "chat_only", "activity_only"],
      disclosureRevision: 4,
    });

    jsonParseStarted = false;
    const resyncJsonPromise = hJson.api.resyncAfterDisclosureChange();
    await new Promise((r) => setTimeout(r, 15));
    expect(jsonParseStarted).toBe(true);
    expect(hJson.api.getState().disclosureResyncPending).toBe(true);

    // Emit live SSE seq 3 specifically while eventsRes.json() is pending
    emitSseJson("stream_event", {
      id: "jp_live_3",
      seq: 3,
      kind: "activity",
      ts: 2003,
      payload: { toolName: "bash", summary: "Live during json()", rawStdout: "SYNTHETIC_STRIP_JSON", suppressedFields: [] },
      redactions: { count: 0, categories: [] },
    });
    expect(hJson.api.getState().activeResyncLiveBuffer.length).toBe(1);

    releaseJsonParse();
    await resyncJsonPromise;

    expect(hJson.api.getState().disclosureResyncPending).toBe(false);
    expect(hJson.api.getState().received.map((e) => e.id)).toEqual(["jp_1", "jp_2", "jp_live_3"]);
    expect(hJson.api.getState().maxSeenSeq).toBe(3);
    const jpLive3 = hJson.api.getState().received.find((e) => e.id === "jp_live_3")!;
    expect((jpLive3.payload as Record<string, unknown>).rawStdout).toBeUndefined();
  });

  test("Astra Re-review 5: static 5,000-event and >5,000-event (5,500) backlogs paginate to completion and render the feed", async () => {
    for (const { totalEvents, expectedPages } of [
      { totalEvents: 5000, expectedPages: 11 },
      { totalEvents: 5500, expectedPages: 12 },
    ]) {
      let pagesRequested = 0;

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            pagesRequested += 1;
            const m = /afterSeq=(\d+)/.exec(url);
            const afterSeq = m ? Number(m[1]) : 0;
            const count = Math.max(0, Math.min(500, totalEvents - afterSeq));
            const events = Array.from({ length: count }, (_, idx) => {
              const seq = afterSeq + idx + 1;
              return {
                id: `ev_${seq}`,
                seq,
                kind: "activity",
                ts: 10000 + seq,
                payload: { toolName: "bash", summary: `Step ${seq}`, suppressedFields: [] },
                redactions: { count: 0, categories: [] },
              };
            });
            const nextCursor = count > 0 ? afterSeq + count : afterSeq;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events,
                nextCursor,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth(`g_${totalEvents}`, `tok_${totalEvents}`);
      h.api.setDisclosureLevel("activity_plus_chat");

      await h.api.resyncAfterDisclosureChange();

      expect(pagesRequested).toBe(expectedPages);
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      expect(h.api.getState().received.length).toBe(totalEvents);
      expect(h.api.getState().maxSeenSeq).toBe(totalEvents);
      expect(h.getEl("g-feed").innerHTML).toContain(`${totalEvents} steps`);
      expect(h.scheduledTimeouts.filter((t) => !t.cleared && t.ms === 2000).length).toBe(0);
    }
  });

  test("Astra Re-review 6: terminal 401/403/410 during resync status or backlog fetch clears disclosureResyncPending, stops retries, and applies terminal UI state", async () => {
    const cases: Array<{
      name: string;
      failOn: "status" | "events";
      statusCode: 401 | 403 | 410;
      body: Record<string, unknown>;
      infoState?: string;
      expectedStreamState: "expired" | "stopped";
      expectedHeaderText: "EXPIRED" | "STOPPED";
      expectedWaitContains: string;
    }> = [
      {
        name: "status 403 STREAM_EXPIRED",
        failOn: "status",
        statusCode: 403,
        body: { error: "Stream has expired", code: "STREAM_EXPIRED" },
        expectedStreamState: "expired",
        expectedHeaderText: "EXPIRED",
        expectedWaitContains: "期限",
      },
      {
        name: "status 403 GUEST_NOT_APPROVED (revoked)",
        failOn: "status",
        statusCode: 403,
        body: { error: "Guest revoked", code: "GUEST_NOT_APPROVED" },
        expectedStreamState: "stopped",
        expectedHeaderText: "STOPPED",
        expectedWaitContains: "切断",
      },
      {
        name: "status 410 stream_stopped",
        failOn: "status",
        statusCode: 410,
        body: { error: "stream_stopped", reason: "stream_stopped" },
        expectedStreamState: "stopped",
        expectedHeaderText: "STOPPED",
        expectedWaitContains: "終了",
      },
      {
        name: "events 403 STREAM_STOPPED",
        failOn: "events",
        statusCode: 403,
        body: { error: "Stream has been stopped", code: "STREAM_STOPPED" },
        expectedStreamState: "stopped",
        expectedHeaderText: "STOPPED",
        expectedWaitContains: "終了",
      },
      {
        name: "events 403 generic revoked (info active)",
        failOn: "events",
        statusCode: 403,
        body: { error: "Approved guest token required" },
        infoState: "active",
        expectedStreamState: "stopped",
        expectedHeaderText: "STOPPED",
        expectedWaitContains: "切断",
      },
      {
        name: "events 410 stream_expired",
        failOn: "events",
        statusCode: 410,
        body: { error: "stream_expired", reason: "stream_expired" },
        expectedStreamState: "expired",
        expectedHeaderText: "EXPIRED",
        expectedWaitContains: "期限",
      },
      {
        name: "events 401 unauthorized",
        failOn: "events",
        statusCode: 401,
        body: { error: "unauthorized" },
        infoState: "active",
        expectedStreamState: "stopped",
        expectedHeaderText: "STOPPED",
        expectedWaitContains: "切断",
      },
    ];

    for (const tc of cases) {
      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/info") {
            return { ok: true, status: 200, json: async () => ({ state: tc.infoState ?? "active" }) };
          }
          if (url === "/api/stream/status") {
            if (tc.failOn === "status") {
              return { ok: false, status: tc.statusCode, json: async () => tc.body };
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat" },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            if (tc.failOn === "events") {
              return { ok: false, status: tc.statusCode, json: async () => tc.body };
            }
            return { ok: true, status: 200, json: async () => ({ events: [], nextCursor: 0 }) };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_term", "tok_term");
      h.api.setDisclosureLevel("activity_plus_chat");
      h.scheduledTimeouts.length = 0;

      await h.api.resyncAfterDisclosureChange();

      expect(h.api.getState().disclosureResyncPending, tc.name).toBe(false);
      expect(h.api.getState().streamState, tc.name).toBe(tc.expectedStreamState);
      expect(h.getEl("g-status-text").textContent, tc.name).toBe(tc.expectedHeaderText);
      expect(h.getEl("g-wait").textContent, tc.name).toContain(tc.expectedWaitContains);
      expect(h.scheduledTimeouts.filter((t) => !t.cleared && t.ms >= 300 && t.ms <= 5000).length, tc.name).toBe(0);
    }
  });

  test("Astra Re-review 7: auto-admission boot() reveals knock-view and keeps retry button enabled after network/HTTP failure", async () => {
    // 7A: Network rejection during auto-admission boot() reveals #knock-view and allows clicking #btn-knock to recover
    let knockAttempt = 0;
    const hNet = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/info") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
          };
        }
        if (url === "/api/knock") {
          knockAttempt += 1;
          if (knockAttempt === 1) {
            throw new Error("synthetic network failure");
          }
          return {
            ok: true,
            status: 201,
            json: async () => ({ guestId: "g_retry", guestToken: "tok_retry", state: "approved" }),
          };
        }
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              admissionMode: "auto",
              disclosure: { level: "activity_plus_chat" },
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ events: [], nextCursor: 0, disclosureLevel: "activity_plus_chat" }),
          };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });

    // Both views start hidden before boot(), matching renderGuestUiHtml markup
    expect(hNet.getEl("knock-view").classList.contains("hidden")).toBe(true);
    expect(hNet.getEl("live-view").classList.contains("hidden")).toBe(true);

    await hNet.api.boot();

    expect(knockAttempt).toBe(1);
    expect(hNet.api.getState().liveStarted).toBe(false);
    expect(hNet.getEl("knock-view").classList.contains("hidden")).toBe(false);
    expect(hNet.getEl("live-view").classList.contains("hidden")).toBe(true);
    expect(hNet.getEl("btn-knock").disabled).toBe(false);
    expect(hNet.getEl("knock-msg").textContent).toContain("通信エラー");

    // Clicking the visible retry button recovers and enters live-view
    hNet.getEl("btn-knock").click();
    await new Promise((r) => setTimeout(r, 20));
    expect(knockAttempt).toBe(2);
    expect(hNet.api.getState().liveStarted).toBe(true);
    expect(hNet.getEl("knock-view").classList.contains("hidden")).toBe(true);
    expect(hNet.getEl("live-view").classList.contains("hidden")).toBe(false);

    // 7B: Non-2xx /api/knock response during auto-admission boot() also reveals #knock-view and enables retry
    const h500 = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/info") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
          };
        }
        if (url === "/api/knock") {
          return { ok: false, status: 503, json: async () => ({ error: "temporarily unavailable" }) };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });

    await h500.api.boot();
    expect(h500.api.getState().liveStarted).toBe(false);
    expect(h500.getEl("knock-view").classList.contains("hidden")).toBe(false);
    expect(h500.getEl("btn-knock").disabled).toBe(false);
    expect(h500.getEl("knock-msg").textContent).toContain("接続できませんでした");

    // 7C: If host switched from auto -> manual between /api/info and /api/knock (pending state), #knock-view is revealed
    const hPending = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/info") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
          };
        }
        if (url === "/api/knock") {
          return {
            ok: true,
            status: 201,
            json: async () => ({ guestId: "g_pend", guestToken: "tok_pend", state: "pending" }),
          };
        }
        if (url === "/api/knock/g_pend/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ state: "pending", streamState: "active" }),
          };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });

    await hPending.api.boot();
    expect(hPending.api.getState().liveStarted).toBe(false);
    expect(hPending.getEl("knock-view").classList.contains("hidden")).toBe(false);
    expect(hPending.getEl("knock-msg").textContent).toContain("承認を待っています");
  });

  test("Astra Re-review R2-1: Guest UI preserves explicitly expanded child toolLog+transcript while stripping both transcript and toolLog when unauthorized or revoked", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "claude" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: true },
    });
    const guest = session.knock({ guestName: "GuestSub" });
    const now = Date.now();
    session.ingest({
      id: "sub_expanded",
      ts: now,
      kind: "subagent_event",
      parentEventId: "root_1",
      childId: "child-expanded",
      title: "Expanded Worker",
      status: "done",
      summary: "Expanded summary",
      rawTranscript: "SYNTHETIC_EXPANDED_TRANSCRIPT",
      rawToolLog: "SYNTHETIC_EXPANDED_TOOLLOG",
    });
    session.ingest({
      id: "sub_collapsed",
      ts: now + 1,
      kind: "subagent_event",
      parentEventId: "root_1",
      childId: "child-collapsed",
      title: "Collapsed Worker",
      status: "done",
      summary: "Collapsed summary",
      rawTranscript: "SYNTHETIC_COLLAPSED_TRANSCRIPT",
      rawToolLog: "SYNTHETIC_COLLAPSED_TOOLLOG",
    });

    const createSessionBackedHarness = () =>
      createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => session.getStatusForGuest(guest.guestId),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const afterMatch = /afterSeq=(\d+)/.exec(url);
            const limitMatch = /limit=(\d+)/.exec(url);
            const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
            const limit = limitMatch ? Number(limitMatch[1]) : 500;
            const events = session.getRecentEventsForGuest(guest.guestId, {
              afterSeq,
              limit,
              direction: "forward",
            });
            const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
            const st = session.getStatusForGuest(guest.guestId);
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events,
                nextCursor,
                disclosureLevel: st.disclosure.level,
                disclosure: st.disclosure,
                disclosureRevision: st.disclosureRevision,
                allowedGuestViews: st.allowedGuestViews,
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

    // Phase 1: Initial share with includeSubagentLogs: true -> both children show transcript + toolLog
    const h = createSessionBackedHarness();
    h.api.setGuestAuth(guest.guestId, "tok_r2_2");
    h.api.enterLive();
    await new Promise((r) => setTimeout(r, 25));

    expect(h.api.getState().received).toHaveLength(2);
    const initExp = h.api.getState().received.find((e) => e.id === "sub_expanded")!.payload as Record<string, unknown>;
    const initCol = h.api.getState().received.find((e) => e.id === "sub_collapsed")!.payload as Record<string, unknown>;
    expect(initExp.transcript).toBe("SYNTHETIC_EXPANDED_TRANSCRIPT");
    expect(initExp.toolLog).toBe("SYNTHETIC_EXPANDED_TOOLLOG");
    expect(initCol.transcript).toBe("SYNTHETIC_COLLAPSED_TRANSCRIPT");
    expect(initCol.toolLog).toBe("SYNTHETIC_COLLAPSED_TOOLLOG");

    // Phase 2: Host disables global includeSubagentLogs and explicitly expands ONLY child-expanded
    session.setDisclosure({ includeSubagentLogs: false });
    session.expandSubagent("child-expanded");
    await h.api.resyncAfterDisclosureChange();

    const expAfter = h.api.getState().received.find((e) => e.id === "sub_expanded")!.payload as Record<string, unknown>;
    const colAfter = h.api.getState().received.find((e) => e.id === "sub_collapsed")!.payload as Record<string, unknown>;
    expect(expAfter.logsHidden).toBe(false);
    expect(expAfter.transcript).toBe("SYNTHETIC_EXPANDED_TRANSCRIPT");
    expect(expAfter.toolLog).toBe("SYNTHETIC_EXPANDED_TOOLLOG");
    expect(colAfter.logsHidden).toBe(true);
    expect(colAfter.transcript).toBeUndefined();
    expect(colAfter.toolLog).toBeUndefined();

    // Client-side defense-in-depth: an event omitting required logsHidden is rejected outright,
    // and an event with logsHidden=true under includeSubagentLogs=false strips BOTH transcript and toolLog.
    expect(
      h.api.addEventDedup({
        id: "sub_unauth_omitted",
        seq: 98,
        kind: "subagent_summary",
        ts: now + 98,
        payload: {
          parentEventId: "root_1",
          childId: "child-unauth",
          title: "Unauth Worker",
          status: "done",
          touchedFiles: [],
          transcript: "SYNTHETIC_UNAUTH_TRANSCRIPT",
          toolLog: "SYNTHETIC_UNAUTH_TOOLLOG",
        },
        redactions: { count: 0, categories: [] },
      }),
    ).toBe(false);
    expect(
      h.api.addEventDedup({
        id: "sub_unauth_direct",
        seq: 99,
        kind: "subagent_summary",
        ts: now + 99,
        payload: {
          parentEventId: "root_1",
          childId: "child-unauth",
          title: "Unauth Worker",
          status: "done",
          touchedFiles: [],
          logsHidden: true,
          transcript: "SYNTHETIC_UNAUTH_TRANSCRIPT",
          toolLog: "SYNTHETIC_UNAUTH_TOOLLOG",
        },
        redactions: { count: 0, categories: [] },
      }),
    ).toBe(true);
    const unauthPayload = h.api.getState().received.find((e) => e.id === "sub_unauth_direct")!.payload as Record<
      string,
      unknown
    >;
    expect(unauthPayload.logsHidden).toBe(true);
    expect(unauthPayload.transcript).toBeUndefined();
    expect(unauthPayload.toolLog).toBeUndefined();

    // Phase 3: Fresh guest booting while includeSubagentLogs=false and child-expanded is expanded
    // must keep child-expanded's authorized transcript+toolLog even when stricterOnBoot fires!
    const hFresh = createSessionBackedHarness();
    hFresh.api.setGuestAuth(guest.guestId, guest.token);
    hFresh.api.enterLive();
    await new Promise((r) => setTimeout(r, 25));

    const freshExp = hFresh.api.getState().received.find((e) => e.id === "sub_expanded")!.payload as Record<
      string,
      unknown
    >;
    const freshCol = hFresh.api.getState().received.find((e) => e.id === "sub_collapsed")!.payload as Record<
      string,
      unknown
    >;
    expect(freshExp.logsHidden).toBe(false);
    expect(freshExp.transcript).toBe("SYNTHETIC_EXPANDED_TRANSCRIPT");
    expect(freshExp.toolLog).toBe("SYNTHETIC_EXPANDED_TOOLLOG");
    expect(freshCol.logsHidden).toBe(true);
    expect(freshCol.transcript).toBeUndefined();
    expect(freshCol.toolLog).toBeUndefined();

    // Phase 4: Host collapses child-expanded -> reload strips BOTH transcript and toolLog
    session.collapseSubagent("child-expanded");
    await hFresh.api.resyncAfterDisclosureChange();
    const freshExpCollapsed = hFresh.api.getState().received.find((e) => e.id === "sub_expanded")!.payload as Record<
      string,
      unknown
    >;
    expect(freshExpCollapsed.logsHidden).toBe(true);
    expect(freshExpCollapsed.transcript).toBeUndefined();
    expect(freshExpCollapsed.toolLog).toBeUndefined();
  });

  test("Astra Re-review R2-2: idle connected Guest UI immediately resyncs on attachment approval and revocation via SSE disclosure push", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat", attachmentPolicy: "per_item_approve" },
    });
    const guest = session.knock({ guestName: "IdleGuest" });
    const ingested = session.ingest({
      id: "msg_att",
      ts: Date.now(),
      kind: "message",
      role: "assistant",
      text: "Synthetic diagram attached",
      attachments: [
        {
          id: "att-raw-1",
          name: "diagram.png",
          mimeType: "image/png",
          kind: "image",
          summary: "Synthetic diagram",
          dataBase64: Buffer.from("synthetic-png-bytes").toString("base64"),
        },
      ],
    });
    if (ingested.status !== "emitted" || ingested.event.kind !== "chat") {
      throw new Error("Expected emitted chat event");
    }
    const attId = ingested.event.payload.attachments![0]!.id;

    let pollRequests = 0;
    const h = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => session.getStatusForGuest(guest.guestId),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          if (url.includes("waitMs=")) pollRequests += 1;
          const afterMatch = /afterSeq=(\d+)/.exec(url);
          const limitMatch = /limit=(\d+)/.exec(url);
          const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
          const limit = limitMatch ? Number(limitMatch[1]) : 500;
          const events = session.getRecentEventsForGuest(guest.guestId, {
            afterSeq,
            limit,
            direction: "forward",
          });
          const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
          const st = session.getStatusForGuest(guest.guestId);
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events,
              nextCursor,
              disclosureLevel: st.disclosure.level,
              disclosure: st.disclosure,
              disclosureRevision: st.disclosureRevision,
              allowedGuestViews: st.allowedGuestViews,
            }),
          };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });

    h.api.setGuestAuth(guest.guestId, "tok_r2_2");
    h.api.enterLive();
    await new Promise((r) => setTimeout(r, 20));

    const es = h.createdEventSources[0]!;
    const emitSse = (type: string, data: unknown) => {
      const fns = es.listeners.get(type) ?? [];
      for (const fn of fns) fn({ data: JSON.stringify(data) });
    };

    // Simulate initial SSE disclosure + healthy ping heartbeat (keeps fallback polling completely idle)
    const initialStatus = session.getStatusForGuest(guest.guestId);
    emitSse("disclosure", {
      level: initialStatus.disclosure.level,
      allowedGuestViews: initialStatus.allowedGuestViews,
      disclosureRevision: initialStatus.disclosureRevision,
    });
    emitSse("ping", {
      state: initialStatus.state,
      remainingMs: initialStatus.remainingMs,
      expiresAt: initialStatus.expiresAt,
    });

    // Subscribe to real SharedStreamSession disclosure listener exactly like PeekfeedSidecarServer does
    const unsubscribe = session.subscribeDisclosure((level) => {
      const st = session.getStatusForGuest(guest.guestId);
      emitSse("disclosure", {
        level,
        allowedGuestViews: st.allowedGuestViews,
        disclosureRevision: st.disclosureRevision,
      });
    });

    try {
      const getAtt = () => {
        const msg = h.api.getState().received.find((e) => e.id === "msg_att")!;
        return ((msg.payload as { attachments?: Array<{ id: string; shared: boolean; url?: string }> }).attachments ??
          [])[0]!;
      };

      expect(getAtt().shared).toBe(false);
      expect(getAtt().url).toBeUndefined();

      // Direction 1: Approve attachment while viewer is idle -> SSE disclosure fires -> immediate resync
      expect(session.approveAttachment(attId)).toBe(true);
      await new Promise((r) => setTimeout(r, 25));
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      expect(getAtt().shared).toBe(true);
      expect(getAtt().url).toBe(`/api/stream/attachments/${attId}`);

      // Direction 2: Revoke attachment while viewer is idle -> SSE disclosure fires -> immediate resync
      session.revokeAttachment(attId);
      await new Promise((r) => setTimeout(r, 25));
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      expect(getAtt().shared).toBe(false);
      expect(getAtt().url).toBeUndefined();

      // Fallback long-polling never ran because SSE remained healthy and pushed disclosure directly
      expect(pollRequests).toBe(0);
    } finally {
      unsubscribe();
    }
  });

  test("Astra Re-review R2-3 / R3-2: resync live SSE buffer overflow preserves buffered prefix across server eviction without dropping any events (including chained overflow)", async () => {
    const SERVER_RETENTION_LIMIT = 1000;
    let releaseFinalPage!: () => void;
    const finalPageHold = new Promise<void>((r) => {
      releaseFinalPage = r;
    });
    let finalPageStarted = false;
    let totalServerEvents = 2;
    const requestedAfterSeqs: number[] = [];

    let releaseSecondCatchUpTrigger!: () => void;
    const secondCatchUpHold = new Promise<void>((r) => {
      releaseSecondCatchUpTrigger = r;
    });
    let secondOverflowTriggered = false;
    let triggerChainedOverflow = false;

    const makeEvent = (seq: number, extraPayload: Record<string, unknown> = {}) => ({
      id: `ov_ev_${seq}`,
      seq,
      kind: "activity",
      ts: 50_000 + seq,
      payload: { toolName: "bash", summary: `Overflow event ${seq}`, suppressedFields: [], ...extraPayload },
      redactions: { count: 0, categories: [] },
    });

    const h = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 9,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          const afterMatch = /afterSeq=(\d+)/.exec(url);
          const limitMatch = /limit=(\d+)/.exec(url);
          const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
          const limit = limitMatch ? Number(limitMatch[1]) : 500;
          requestedAfterSeqs.push(afterSeq);

          if (afterSeq === 0 && !finalPageStarted) {
            finalPageStarted = true;
            await finalPageHold;
            // Final backlog response was formed with only seq 1..2 BEFORE the 5,010-event burst!
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: [makeEvent(1), makeEvent(2)],
                nextCursor: 2,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 9,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }

          // Freeze snapshotTotal BEFORE awaiting so pass 1 genuinely ends at 1402 while pass 2
          // catches up 1403..2802! Enforce the 1,000-event server retention window:
          // anything older than (responseTotal - 1000 + 1) has already been evicted on the server.
          const responseTotal = totalServerEvents;
          if (triggerChainedOverflow && afterSeq === 1002 && !secondOverflowTriggered) {
            secondOverflowTriggered = true;
            await secondCatchUpHold;
          }

          const minRetainedSeq = Math.max(1, responseTotal - SERVER_RETENTION_LIMIT + 1);
          const effectiveStart = Math.max(afterSeq + 1, minRetainedSeq);
          const available = Math.max(0, responseTotal - effectiveStart + 1);
          const count = Math.min(limit, available);
          const events = Array.from({ length: count }, (_, idx) => makeEvent(effectiveStart + idx));
          const nextCursor = count > 0 ? effectiveStart + count - 1 : afterSeq;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events,
              nextCursor,
              disclosureLevel: "activity_plus_chat",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 9,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
            }),
          };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });

    h.api.setGuestAuth("g_ovf", "tok_ovf");
    h.api.enterLive();
    await new Promise((r) => setTimeout(r, 15));
    const es = h.createdEventSources[0]!;
    const emitSse = (type: string, data: unknown) => {
      const fns = es.listeners.get(type) ?? [];
      for (const fn of fns) fn({ data: JSON.stringify(data) });
    };
    // Confirm SSE disclosure revision 9 (matching real server replaySseBacklog)
    emitSse("disclosure", {
      level: "activity_plus_chat",
      allowedGuestViews: ["all", "chat_only", "activity_only"],
      disclosureRevision: 9,
    });

    // Start resync; hold final backlog page (seq 1..2) in flight
    finalPageStarted = false;
    requestedAfterSeqs.length = 0;
    triggerChainedOverflow = true;
    const resyncPromise = h.api.resyncAfterDisclosureChange();
    await new Promise((r) => setTimeout(r, 15));
    expect(finalPageStarted).toBe(true);
    expect(h.api.getState().disclosureResyncPending).toBe(true);

    // Burst 1: 1,400 live SSE events (seq 3..1402) arrive while final backlog page (seq 1..2) is in flight.
    // Server now retains ONLY seq 403..1402 (3..402 are evicted on the server!), so the viewer MUST
    // preserve & merge its bounded 1,000-event buffered prefix (3..1002) and fetch only the tail after 1002.
    totalServerEvents = 1402;
    for (let seq = 3; seq <= 1402; seq += 1) {
      const extra = seq === 3 ? { rawStdout: "SYNTHETIC_EVICTED_PREFIX_RAW_STDOUT" } : {};
      emitSse("stream_event", makeEvent(seq, extra));
    }
    expect(h.api.getState().activeResyncLiveBuffer.length).toBe(1000);
    expect(h.api.getState().activeResyncLiveBufferOverflow).toBe(true);

    // Release final backlog page -> catch-up pass 1 merges 3..1002, requests afterSeq=1002, and pauses
    releaseFinalPage();
    await new Promise((r) => setTimeout(r, 30));
    expect(secondOverflowTriggered).toBe(true);
    expect(h.api.getState().disclosureResyncPending).toBe(true);

    // Burst 2 (chained overflow DURING catch-up pass 1!): 1,400 more SSE events (seq 1403..2802) arrive.
    // Server evicts everything before 1803, retaining ONLY 1803..2802!
    for (let seq = 1403; seq <= 2802; seq += 1) {
      const extra = seq === 1403 ? { rawStdout: "SYNTHETIC_CHAINED_PREFIX_RAW_STDOUT" } : {};
      emitSse("stream_event", makeEvent(seq, extra));
    }
    expect(h.api.getState().activeResyncLiveBuffer.length).toBe(1000);
    expect(h.api.getState().activeResyncLiveBufferOverflow).toBe(true);

    // Make server have up to 2802 (retaining only 1803..2802) for catch-up pass 2, release pass 1
    totalServerEvents = 2802;
    releaseSecondCatchUpTrigger();

    await resyncPromise;

    expect(h.api.getState().disclosureResyncPending).toBe(false);
    expect(h.api.getState().activeResyncLiveBuffer.length).toBe(0);
    expect(h.api.getState().activeResyncLiveBufferOverflow).toBe(false);
    // Catch-up started from the highest contiguous preserved cursor (1002 and 2402), NOT 2 or 1402
    expect(requestedAfterSeqs).toContain(1002);
    expect(requestedAfterSeqs).toContain(2402);
    expect(requestedAfterSeqs).not.toContain(2);
    expect(h.api.getState().received.length).toBe(2802);
    expect(h.api.getState().maxSeenSeq).toBe(2802);
    // Verify zero gaps across every single sequence number 1..2802 (including 3..402 and 1403..1802 evicted on server!)
    const receivedSeqs = h.api.getState().received.map((e) => e.seq);
    expect(receivedSeqs[0]).toBe(1);
    expect(receivedSeqs[2]).toBe(3);
    expect(receivedSeqs[401]).toBe(402);
    expect(receivedSeqs[1002]).toBe(1003);
    expect(receivedSeqs[1401]).toBe(1402);
    expect(receivedSeqs[1801]).toBe(1802);
    expect(receivedSeqs[2801]).toBe(2802);
    for (let i = 0; i < receivedSeqs.length; i += 1) {
      if (receivedSeqs[i] !== i + 1) {
        throw new Error(`Gap detected at index ${i}: expected seq ${i + 1}, got ${receivedSeqs[i]}`);
      }
    }
    // Preserved overflow-prefix events were sanitized under includeRawStdout: false
    expect((h.api.getState().received[2]!.payload as Record<string, unknown>).rawStdout).toBeUndefined();
    expect((h.api.getState().received[1402]!.payload as Record<string, unknown>).rawStdout).toBeUndefined();

    // Subsequent live SSE event seq 2803 appends cleanly with zero gaps and strips rawStdout
    emitSse("stream_event", makeEvent(2803, { rawStdout: "SYNTHETIC_POST_OVERFLOW_STRIP" }));
    expect(h.api.getState().received.length).toBe(2803);
    expect(h.api.getState().maxSeenSeq).toBe(2803);
    const lastEv = h.api.getState().received[2802]!;
    expect(lastEv.seq).toBe(2803);
    expect((lastEv.payload as Record<string, unknown>).rawStdout).toBeUndefined();
  });

  test("Astra Re-review R3-1: boot-time same-level subagent collapse between initial history and SSE connect purges revoked logs (with revision mismatch, missing SSE revision, and multi-page initial history drift)", async () => {
    const setupSessionWithExpandedChild = () => {
      const session = new SharedStreamSession({
        publisher: { kind: "custom" },
        scope: { kind: "session", cutoff: { mode: "all" } },
        admissionMode: "auto",
        disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
      });
      const guest = session.knock({ guestName: "BootRaceGuest" });
      session.expandSubagent("child_boot_1");
      session.ingest({
        id: "sub_boot_1",
        ts: Date.now(),
        kind: "subagent_event",
        parentEventId: "root_boot",
        childId: "child_boot_1",
        title: "Synthetic worker",
        status: "running",
        summary: "Inspecting synthetic fixture",
        touchedFiles: ["src/demo.ts"],
        rawTranscript: "SYNTHETIC_BOOT_TRANSCRIPT_SECRET",
        rawToolLog: "SYNTHETIC_BOOT_TOOL_SECRET",
      });
      return { session, guest };
    };

    // Case 1A: Initial history returns rev 1 (expanded child); host collapses child (rev 2, SAME disclosure level)
    // before SSE connects. First SSE `disclosure` frame carries rev 2 -> viewer reconciles revision and purges logs.
    {
      const { session, guest } = setupSessionWithExpandedChild();
      let releaseStatus!: () => void;
      const statusHold = new Promise<void>((r) => {
        releaseStatus = r;
      });
      let statusCalls = 0;

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            statusCalls += 1;
            if (statusCalls === 1) {
              // Hold initial status request until after SSE triggers resync so SSE is the one catching the drift
              await statusHold;
            }
            return {
              ok: true,
              status: 200,
              json: async () => session.getStatusForGuest(guest.guestId),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const afterMatch = /afterSeq=(\d+)/.exec(url);
            const limitMatch = /limit=(\d+)/.exec(url);
            const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
            const limit = limitMatch ? Number(limitMatch[1]) : 500;
            const events = session.getRecentEventsForGuest(guest.guestId, {
              afterSeq,
              limit,
              direction: "forward",
            });
            const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
            const st = session.getStatusForGuest(guest.guestId);
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events,
                nextCursor,
                disclosureLevel: st.disclosure.level,
                disclosure: st.disclosure,
                disclosureRevision: st.disclosureRevision,
                allowedGuestViews: st.allowedGuestViews,
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth(guest.guestId, "tok_r2_2");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 20));

      // Confirm initial history loaded the expanded child logs at rev 1
      const beforeRow = h.api.getState().received.find((e) => e.id === "sub_boot_1")!;
      expect((beforeRow.payload as Record<string, unknown>).transcript).toBe("SYNTHETIC_BOOT_TRANSCRIPT_SECRET");
      expect((beforeRow.payload as Record<string, unknown>).toolLog).toBe("SYNTHETIC_BOOT_TOOL_SECRET");
      expect((beforeRow.payload as Record<string, unknown>).logsHidden).toBe(false);

      // Host collapses child at the SAME disclosure level ("activity_plus_chat") BEFORE SSE connects
      session.collapseSubagent("child_boot_1");
      const afterCollapseStatus = session.getStatusForGuest(guest.guestId);
      const sanitizedReplay = session.getRecentEventsForGuest(guest.guestId, { afterSeq: 0 })[0]!;

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      // SSE connects: emits initial `disclosure` frame (same level, rev 2) + replays sanitized row at same seq
      emitSse("disclosure", {
        level: afterCollapseStatus.disclosure.level,
        allowedGuestViews: afterCollapseStatus.allowedGuestViews,
        disclosureRevision: afterCollapseStatus.disclosureRevision,
      });
      emitSse("stream_event", sanitizedReplay);
      releaseStatus();
      await new Promise((r) => setTimeout(r, 30));

      expect(h.api.getState().disclosureResyncPending).toBe(false);
      const afterRow = h.api.getState().received.find((e) => e.id === "sub_boot_1")!;
      expect((afterRow.payload as Record<string, unknown>).logsHidden).toBe(true);
      expect((afterRow.payload as Record<string, unknown>).transcript).toBeUndefined();
      expect((afterRow.payload as Record<string, unknown>).toolLog).toBeUndefined();
      expect(h.getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_BOOT_TRANSCRIPT_SECRET");
      expect(h.getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_BOOT_TOOL_SECRET");
    }

    // Case 1B: Same boot race, EXCEPT the first SSE `disclosure` frame omits `disclosureRevision`
    // -> viewer fails closed and triggers a verified resync, purging revoked logs.
    {
      const { session, guest } = setupSessionWithExpandedChild();
      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => session.getStatusForGuest(guest.guestId),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const afterMatch = /afterSeq=(\d+)/.exec(url);
            const limitMatch = /limit=(\d+)/.exec(url);
            const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
            const limit = limitMatch ? Number(limitMatch[1]) : 500;
            const events = session.getRecentEventsForGuest(guest.guestId, {
              afterSeq,
              limit,
              direction: "forward",
            });
            const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
            const st = session.getStatusForGuest(guest.guestId);
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events,
                nextCursor,
                disclosureLevel: st.disclosure.level,
                disclosure: st.disclosure,
                disclosureRevision: st.disclosureRevision,
                allowedGuestViews: st.allowedGuestViews,
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth(guest.guestId, "tok_r2_2");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 20));
      expect(
        (h.api.getState().received.find((e) => e.id === "sub_boot_1")!.payload as Record<string, unknown>).transcript,
      ).toBe("SYNTHETIC_BOOT_TRANSCRIPT_SECRET");

      session.collapseSubagent("child_boot_1");
      const st = session.getStatusForGuest(guest.guestId);
      const sanitizedReplay = session.getRecentEventsForGuest(guest.guestId, { afterSeq: 0 })[0]!;
      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      // First SSE disclosure frame has NO disclosureRevision field at all
      emitSse("disclosure", {
        level: st.disclosure.level,
        allowedGuestViews: st.allowedGuestViews,
      });
      emitSse("stream_event", sanitizedReplay);
      await new Promise((r) => setTimeout(r, 30));

      expect(h.api.getState().disclosureResyncPending).toBe(false);
      const afterRow = h.api.getState().received.find((e) => e.id === "sub_boot_1")!;
      expect((afterRow.payload as Record<string, unknown>).logsHidden).toBe(true);
      expect((afterRow.payload as Record<string, unknown>).transcript).toBeUndefined();
      expect((afterRow.payload as Record<string, unknown>).toolLog).toBeUndefined();
      expect(h.getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_BOOT_TRANSCRIPT_SECRET");
      expect(h.getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_BOOT_TOOL_SECRET");
    }

    // Case 1C: Multi-page initial history where page 1 returns rev 1 (expanded child) and host collapses
    // child before page 2 (rev 2) -> initial history detects page revision mismatch and resyncs cleanly.
    {
      let expanded = true;
      let rev = 1;
      let page1Fetches = 0;
      const makePage1 = (withLogs: boolean) =>
        Array.from({ length: 500 }, (_, i) =>
          i === 0
            ? {
                id: "sub_page1",
                seq: 1,
                kind: "subagent_summary",
                ts: 1000,
                payload: withLogs
                  ? {
                      parentEventId: "root_p1",
                      childId: "child_p1",
                      title: "Paged child",
                      status: "running",
                      summary: "Paged summary",
                      touchedFiles: [],
                      logsHidden: false,
                      transcript: "SYNTHETIC_PAGED_BOOT_TRANSCRIPT",
                      toolLog: "SYNTHETIC_PAGED_BOOT_TOOLLOG",
                    }
                  : {
                      parentEventId: "root_p1",
                      childId: "child_p1",
                      title: "Paged child",
                      status: "running",
                      summary: "Paged summary",
                      touchedFiles: [],
                      logsHidden: true,
                    },
                redactions: { count: 0, categories: [] },
              }
            : {
                id: `p1_ev_${i + 1}`,
                seq: i + 1,
                kind: "activity",
                ts: 1000 + i,
                payload: { toolName: "bash", summary: `Item ${i + 1}`, suppressedFields: [] },
                redactions: { count: 0, categories: [] },
              },
        );
      const page2 = [
        {
          id: "p2_ev_501",
          seq: 501,
          kind: "activity",
          ts: 2000,
          payload: { toolName: "bash", summary: "Item 501", suppressedFields: [] },
          redactions: { count: 0, categories: [] },
        },
      ];

      let releaseStatus!: () => void;
      const statusHold = new Promise<void>((r) => {
        releaseStatus = r;
      });
      let statusCalls = 0;

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            statusCalls += 1;
            if (statusCalls === 1) await statusHold;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
                disclosureRevision: rev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            if (url.includes("afterSeq=0")) {
              page1Fetches += 1;
              const snapExpanded = expanded;
              const snapRev = rev;
              if (page1Fetches === 1) {
                // Host collapses child at the SAME disclosure level between initial history page 1 and page 2
                expanded = false;
                rev = 2;
              }
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: makePage1(snapExpanded),
                  nextCursor: 500,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
                  disclosureRevision: snapRev,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            if (url.includes("afterSeq=500")) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: page2,
                  nextCursor: 501,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
                  disclosureRevision: rev,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: [],
                nextCursor: 501,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
                disclosureRevision: rev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_paged_boot", "tok_paged_boot");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 30));
      releaseStatus();
      await new Promise((r) => setTimeout(r, 30));

      expect(page1Fetches).toBeGreaterThanOrEqual(2);
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      expect(h.api.getState().received.length).toBe(501);
      const row = h.api.getState().received.find((e) => e.id === "sub_page1")!;
      expect((row.payload as Record<string, unknown>).logsHidden).toBe(true);
      expect((row.payload as Record<string, unknown>).transcript).toBeUndefined();
      expect((row.payload as Record<string, unknown>).toolLog).toBeUndefined();
      expect(h.getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_PAGED_BOOT_TRANSCRIPT");
      expect(h.getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_PAGED_BOOT_TOOLLOG");
    }
  });

  test("Astra Re-review R3-3: terminal SSE revocation/closure while resync or initial history page is pending invalidates syncEpoch and prevents late response from repopulating feed or overwriting stopped state", async () => {
    // Case 3A: Terminal SSE `revoked` arrives while final resync history page is pending
    {
      let releaseResyncPage!: () => void;
      const resyncPageHold = new Promise<void>((r) => {
        releaseResyncPage = r;
      });
      let resyncPageInFlight = false;
      let holdNextEventsFetch = false;

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 5,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            if (holdNextEventsFetch) {
              resyncPageInFlight = true;
              await resyncPageHold;
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: [
                    {
                      id: "late_goal",
                      seq: 1,
                      kind: "goal_update",
                      ts: 90_000,
                      payload: { goal: "LATE_GOAL_MUST_NOT_APPLY" },
                      redactions: { count: 0, categories: [] },
                    },
                    {
                      id: "late_chat",
                      seq: 2,
                      kind: "chat",
                      ts: 90_001,
                      payload: { role: "assistant", text: "LATE_RESYNC_BODY_MUST_NOT_REPOPULATE" },
                      redactions: { count: 0, categories: [] },
                    },
                  ],
                  nextCursor: 2,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                  disclosureRevision: 5,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: [],
                nextCursor: 0,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 5,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_rev_race", "tok_rev_race");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 15));
      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      // Begin disclosure resync and hold the final /api/stream/events page in flight
      holdNextEventsFetch = true;
      const resyncPromise = h.api.resyncAfterDisclosureChange();
      await new Promise((r) => setTimeout(r, 15));
      expect(resyncPageInFlight).toBe(true);
      expect(h.api.getState().disclosureResyncPending).toBe(true);
      const epochBeforeRevoke = h.api.getState().syncEpoch;

      // Deliver terminal SSE `revoked` event while the final resync page is still pending
      emitSse("revoked", { reason: "revoked" });

      expect(h.api.getState().streamState).toBe("stopped");
      expect(h.api.getState().syncEpoch).toBeGreaterThan(epochBeforeRevoke);
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      expect(es.closed).toBe(true);
      expect(h.getEl("g-status-text").textContent).toBe("STOPPED");
      expect(h.getEl("g-wait").textContent).toBe("切断されました");

      // Now let the late HTTP 200 resync page resolve
      releaseResyncPage();
      await resyncPromise;
      await new Promise((r) => setTimeout(r, 15));

      // Late response MUST NOT repopulate received, DOM feed, goal, or overwrite stopped state
      expect(h.api.getState().streamState).toBe("stopped");
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      expect(h.api.getState().received.length).toBe(0);
      expect(h.getEl("g-feed").innerHTML).not.toContain("LATE_RESYNC_BODY_MUST_NOT_REPOPULATE");
      expect(h.getEl("g-goal").innerHTML).not.toContain("LATE_GOAL_MUST_NOT_APPLY");
      expect(h.getEl("g-status-text").textContent).toBe("STOPPED");
      expect(h.getEl("g-wait").textContent).toBe("切断されました");
    }

    // Case 3B: Terminal SSE `closed` (expired) arrives while initial history page is pending
    {
      let releaseInitialPage!: () => void;
      const initialPageHold = new Promise<void>((r) => {
        releaseInitialPage = r;
      });
      let initialPageInFlight = false;

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat" },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            initialPageInFlight = true;
            await initialPageHold;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: [
                  {
                    id: "late_init_ev",
                    seq: 1,
                    kind: "chat",
                    ts: 91_000,
                    payload: { role: "assistant", text: "LATE_INITIAL_HISTORY_MUST_NOT_COMMIT" },
                    redactions: { count: 0, categories: [] },
                  },
                ],
                nextCursor: 1,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat" },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_exp_race", "tok_exp_race");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 15));
      expect(initialPageInFlight).toBe(true);
      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };
      const epochBeforeClose = h.api.getState().syncEpoch;

      emitSse("closed", { reason: "stream_expired" });

      expect(h.api.getState().streamState).toBe("expired");
      expect(h.api.getState().syncEpoch).toBeGreaterThan(epochBeforeClose);
      expect(h.getEl("g-status-text").textContent).toBe("EXPIRED");
      expect(h.getEl("g-wait").textContent).toBe("共有が終了しました");

      releaseInitialPage();
      await new Promise((r) => setTimeout(r, 20));

      expect(h.api.getState().streamState).toBe("expired");
      expect(h.api.getState().received.length).toBe(0);
      expect(h.getEl("g-feed").innerHTML).not.toContain("LATE_INITIAL_HISTORY_MUST_NOT_COMMIT");
      expect(h.getEl("g-status-text").textContent).toBe("EXPIRED");
    }
  });

  test("Astra Re-review R4-1: delayed SSE stream_event from stale or unconfirmed disclosure revision is dropped after HTTP resync commits revision 2", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
    });
    const guest = session.knock({ guestName: "DelayedSseGuest" });
    session.expandSubagent("child_r4_1");
    session.ingest({
      id: "sub_r4_1",
      ts: Date.now(),
      kind: "subagent_event",
      parentEventId: "root_r4_1",
      childId: "child_r4_1",
      title: "Synthetic child worker",
      status: "running",
      summary: "Working on synthetic fixture",
      touchedFiles: ["src/demo.ts"],
      rawTranscript: "SYNTHETIC_REVOKED_TRANSCRIPT_R4_1",
      rawToolLog: "SYNTHETIC_REVOKED_TOOLLOG_R4_1",
    });

    const h = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => session.getStatusForGuest(guest.guestId),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          const afterMatch = /afterSeq=(\d+)/.exec(url);
          const limitMatch = /limit=(\d+)/.exec(url);
          const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
          const limit = limitMatch ? Number(limitMatch[1]) : 500;
          const events = session.getRecentEventsForGuest(guest.guestId, {
            afterSeq,
            limit,
            direction: "forward",
          });
          const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
          const st = session.getStatusForGuest(guest.guestId);
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events,
              nextCursor,
              disclosureLevel: st.disclosure.level,
              disclosure: st.disclosure,
              disclosureRevision: st.disclosureRevision,
              allowedGuestViews: st.allowedGuestViews,
            }),
          };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });

    h.api.setGuestAuth(guest.guestId, "tok_r4_1");
    h.api.enterLive();
    await new Promise((r) => setTimeout(r, 25));

    const es = h.createdEventSources[0]!;
    const emitSse = (type: string, data: unknown) => {
      const fns = es.listeners.get(type) ?? [];
      for (const fn of fns) fn({ data: JSON.stringify(data) });
    };

    const rev1Status = session.getStatusForGuest(guest.guestId);
    const rev1Str = String(rev1Status.disclosureRevision);
    // SSE initially confirms rev 1
    emitSse("disclosure", {
      level: rev1Status.disclosure.level,
      allowedGuestViews: rev1Status.allowedGuestViews,
      disclosureRevision: rev1Status.disclosureRevision,
    });
    expect(h.api.getState().currentDisclosureRevision).toBe(rev1Str);
    expect(h.api.getState().lastSseDisclosureRevision).toBe(rev1Str);
    expect(
      (h.api.getState().received.find((e) => e.id === "sub_r4_1")!.payload as Record<string, unknown>).transcript,
    ).toBe("SYNTHETIC_REVOKED_TRANSCRIPT_R4_1");

    // Host collapses child_r4_1 (bumps revision to rev 2).
    // HTTP status refresh discovers rev 2 and completes resync BEFORE SSE delivers rev 2 disclosure.
    session.collapseSubagent("child_r4_1");
    const rev2Status = session.getStatusForGuest(guest.guestId);
    const rev2Str = String(rev2Status.disclosureRevision);
    expect(rev2Status.disclosureRevision).toBeGreaterThan(rev1Status.disclosureRevision!);

    await h.api.refreshStatus();
    await new Promise((r) => setTimeout(r, 30));

    expect(h.api.getState().disclosureResyncPending).toBe(false);
    expect(h.api.getState().currentDisclosureRevision).toBe(rev2Str);
    expect(h.api.getState().lastSseDisclosureRevision).toBe(rev1Str);
    const collapsedRow = h.api.getState().received.find((e) => e.id === "sub_r4_1")!;
    expect((collapsedRow.payload as Record<string, unknown>).logsHidden).toBe(true);
    expect((collapsedRow.payload as Record<string, unknown>).transcript).toBeUndefined();
    expect((collapsedRow.payload as Record<string, unknown>).toolLog).toBeUndefined();
    expect(h.getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_REVOKED_TRANSCRIPT_R4_1");

    // Case A: Delayed SSE stream_event from the rev-1 connection carrying logsHidden: false + revoked transcript
    // (both updating the existing subagent at a higher seq AND adding a new subagent card) MUST be dropped!
    emitSse("stream_event", {
      id: "sub_r4_1",
      seq: 50,
      kind: "subagent_summary",
      ts: Date.now(),
      payload: {
        childId: "child_r4_1",
        title: "Synthetic child worker",
        status: "running",
        summary: "Delayed rev-1 update",
        touchedFiles: ["src/demo.ts"],
        logsHidden: false,
        transcript: "SYNTHETIC_REVOKED_TRANSCRIPT_R4_1",
        toolLog: "SYNTHETIC_REVOKED_TOOLLOG_R4_1",
      },
      redactions: { count: 0, categories: [] },
    });
    emitSse("stream_event", {
      id: "sub_r4_delayed_new",
      seq: 51,
      kind: "subagent_summary",
      ts: Date.now(),
      payload: {
        childId: "child_r4_1",
        title: "Delayed rev-1 card",
        status: "completed",
        summary: "Must be dropped",
        touchedFiles: [],
        logsHidden: false,
        transcript: "SYNTHETIC_DELAYED_NEW_TRANSCRIPT_R4_1",
      },
      redactions: { count: 0, categories: [] },
    });

    const afterDelayedRow = h.api.getState().received.find((e) => e.id === "sub_r4_1")!;
    expect((afterDelayedRow.payload as Record<string, unknown>).logsHidden).toBe(true);
    expect((afterDelayedRow.payload as Record<string, unknown>).transcript).toBeUndefined();
    expect((afterDelayedRow.payload as Record<string, unknown>).toolLog).toBeUndefined();
    expect(h.api.getState().received.find((e) => e.id === "sub_r4_delayed_new")).toBeUndefined();
    expect(h.getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_REVOKED_TRANSCRIPT_R4_1");
    expect(h.getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_DELAYED_NEW_TRANSCRIPT_R4_1");

    // Case B: Delayed stale SSE disclosure frame at rev 1 must NOT downgrade currentDisclosureRevision,
    // closes the stale EventSource immediately, clears lastSseDisclosureRevision, and schedules reconnect.
    const epochBeforeStaleDisc = h.api.getState().syncEpoch;
    emitSse("disclosure", {
      level: rev1Status.disclosure.level,
      allowedGuestViews: rev1Status.allowedGuestViews,
      disclosureRevision: rev1Status.disclosureRevision,
    });
    expect(es.closed).toBe(true);
    expect(h.api.getState().currentDisclosureRevision).toBe(rev2Str);
    expect(h.api.getState().lastSseDisclosureRevision).toBeNull();
    expect(h.api.getState().syncEpoch).toBe(epochBeforeStaleDisc);

    // Fire the scheduled 250ms SSE reconnect to get a fresh unconfirmed EventSource
    const reconnectTimer = h.scheduledTimeouts.find((t) => !t.cleared && t.ms === 250);
    expect(reconnectTimer).toBeDefined();
    reconnectTimer!.fn();
    expect(h.createdEventSources.length).toBeGreaterThanOrEqual(2);
    const es2 = h.createdEventSources[h.createdEventSources.length - 1]!;
    const emitSse2 = (type: string, data: unknown) => {
      const fns = es2.listeners.get(type) ?? [];
      for (const fn of fns) fn({ data: JSON.stringify(data) });
    };

    // Case C: Unconfirmed SSE connection (lastSseDisclosureRevision === null)
    // MUST also drop unconfirmed live stream_event frames carrying logsHidden: false + transcript!
    for (const fn of es2.listeners.get("error") ?? []) fn({});
    expect(h.api.getState().lastSseDisclosureRevision).toBeNull();
    emitSse2("stream_event", {
      id: "sub_r4_1",
      seq: 52,
      kind: "subagent_summary",
      ts: Date.now(),
      payload: {
        childId: "child_r4_1",
        title: "Unconfirmed SSE frame",
        status: "running",
        summary: "Must be dropped while unconfirmed",
        touchedFiles: [],
        logsHidden: false,
        transcript: "SYNTHETIC_UNCONFIRMED_TRANSCRIPT_R4_1",
      },
      redactions: { count: 0, categories: [] },
    });
    expect(h.getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_UNCONFIRMED_TRANSCRIPT_R4_1");
    expect(
      (h.api.getState().received.find((e) => e.id === "sub_r4_1")!.payload as Record<string, unknown>).logsHidden,
    ).toBe(true);

    // Case D: Once SSE delivers a disclosure frame confirming rev 2, live rev-2 stream_events are accepted again.
    emitSse2("disclosure", {
      level: rev2Status.disclosure.level,
      allowedGuestViews: rev2Status.allowedGuestViews,
      disclosureRevision: rev2Status.disclosureRevision,
    });
    await new Promise((r) => setTimeout(r, 30));
    expect(h.api.getState().lastSseDisclosureRevision).toBe(rev2Str);
    expect(h.api.getState().currentDisclosureRevision).toBe(rev2Str);
    expect(h.api.getState().disclosureResyncPending).toBe(false);

    emitSse2("stream_event", {
      id: "live_rev2_ok",
      seq: 60,
      kind: "chat",
      ts: Date.now(),
      payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Confirmed rev-2 live event" },
      redactions: { count: 0, categories: [] },
    });
    expect(h.api.getState().received.find((e) => e.id === "live_rev2_ok")).toBeDefined();
    expect(h.getEl("g-feed").innerHTML).toContain("Confirmed rev-2 live event");
  });

  test("Astra Re-review R4-2: single-burst overflow exceeding combined 7,000-event capacity detects unrecoverable server-eviction gap and surfaces explicit truncation notice", async () => {
    const SERVER_RETENTION_LIMIT = 2000;
    const makeEvent = (seq: number, extraPayload: Record<string, unknown> = {}) => ({
      id: `gap_ev_${seq}`,
      seq,
      kind: "activity",
      ts: 60_000 + seq,
      payload: { toolName: "bash", summary: `Burst event ${seq}`, suppressedFields: [], ...extraPayload },
      redactions: { count: 0, categories: [] },
    });

    const runSingleBurstCase = async (burstSize: number) => {
      let releaseFinalPage!: () => void;
      const finalPageHold = new Promise<void>((r) => {
        releaseFinalPage = r;
      });
      let holdNextInitialPage = false;
      let initialPageHeld = false;
      let totalServerEvents = 2;

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 12,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const afterMatch = /afterSeq=(\d+)/.exec(url);
            const limitMatch = /limit=(\d+)/.exec(url);
            const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
            const limit = limitMatch ? Number(limitMatch[1]) : 500;

            if (afterSeq === 0 && holdNextInitialPage && !initialPageHeld) {
              initialPageHeld = true;
              await finalPageHold;
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: [makeEvent(1), makeEvent(2)],
                  nextCursor: 2,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                  disclosureRevision: 12,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }

            const minRetainedSeq = Math.max(1, totalServerEvents - SERVER_RETENTION_LIMIT + 1);
            const effectiveStart = Math.max(afterSeq + 1, minRetainedSeq);
            const available = Math.max(0, totalServerEvents - effectiveStart + 1);
            const count = Math.min(limit, available);
            const events = Array.from({ length: count }, (_, idx) => makeEvent(effectiveStart + idx));
            const nextCursor = count > 0 ? effectiveStart + count - 1 : afterSeq;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events,
                nextCursor,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 12,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth(`g_burst_${burstSize}`, `tok_burst_${burstSize}`);
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 20));

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };
      emitSse("disclosure", {
        level: "activity_plus_chat",
        allowedGuestViews: ["all", "chat_only", "activity_only"],
        disclosureRevision: 12,
      });

      holdNextInitialPage = true;
      const resyncPromise = h.api.resyncAfterDisclosureChange();
      await new Promise((r) => setTimeout(r, 15));
      expect(initialPageHeld).toBe(true);
      expect(h.api.getState().disclosureResyncPending).toBe(true);

      // Single burst of `burstSize` events (seq 3 .. 2 + burstSize) while initial snapshot (seq 1..2) is in flight
      const lastSeq = 2 + burstSize;
      totalServerEvents = lastSeq;
      for (let seq = 3; seq <= lastSeq; seq += 1) {
        const extra = seq === 3 ? { rawStdout: "SYNTHETIC_BURST_STRIP" } : {};
        emitSse("stream_event", makeEvent(seq, extra));
      }

      releaseFinalPage();
      await resyncPromise;
      return h;
    };

    // Case 2A: Exact Astra finding — snapshot at seq 2 + single burst of 3,001 events (seq 3..3003).
    // Browser buffers seq 3..1002 (1,000 cap); server retains ONLY seq 1004..3003 (2,000 cap).
    // seq 1003 is permanently lost -> MUST detect and visibly surface the gap (NO silent incomplete commit!).
    {
      const h = await runSingleBurstCase(3001);
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      expect(h.api.getState().received.length).toBe(3002); // 1..1002 + 1004..3003
      expect(h.api.getState().maxSeenSeq).toBe(3003);
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1003,
        toSeq: 1003,
        missingCount: 1,
        minLost: 1,
        maxLost: 1,
        reason: "resync_overflow_gap",
      });
      const gapBar = h.getEl("g-gap-notice");
      expect(gapBar.classList.contains("hidden")).toBe(false);
      expect(gapBar.getAttribute("data-gap-from")).toBe("1003");
      expect(gapBar.getAttribute("data-gap-to")).toBe("1003");
      expect(gapBar.getAttribute("data-gap-count")).toBe("1");
      expect(h.getEl("g-gap-notice-text").textContent).toContain("1003");
      expect(h.getEl("g-gap-notice-text").textContent).toContain("1件");
      expect((h.api.getState().received[2]!.payload as Record<string, unknown>).rawStdout).toBeUndefined();
    }

    // Case 2B: Multi-event server eviction gap — single burst of 3,050 events (seq 3..3052).
    // Browser buffers 3..1002; server retains 1053..3052 -> exact 50-event gap (1003..1052) surfaced.
    {
      const h = await runSingleBurstCase(3050);
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1003,
        toSeq: 1052,
        missingCount: 50,
        minLost: 50,
        maxLost: 50,
        reason: "resync_overflow_gap",
      });
      const gapBar = h.getEl("g-gap-notice");
      expect(gapBar.classList.contains("hidden")).toBe(false);
      expect(gapBar.getAttribute("data-gap-from")).toBe("1003");
      expect(gapBar.getAttribute("data-gap-to")).toBe("1052");
      expect(gapBar.getAttribute("data-gap-count")).toBe("50");
      expect(h.getEl("g-gap-notice-text").textContent).toContain("1003〜1052");
      expect(h.getEl("g-gap-notice-text").textContent).toContain("50件");
    }

    // Case 2C: Control — single burst of exactly 3,000 events (seq 3..3002).
    // Browser buffers 3..1002; server retains 1003..3002 -> ZERO events lost, NO gap notice shown!
    {
      const h = await runSingleBurstCase(3000);
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      expect(h.api.getState().received.length).toBe(3002);
      expect(h.api.getState().maxSeenSeq).toBe(3002);
      expect(h.api.getState().feedGapNotice).toBeNull();
      expect(h.getEl("g-gap-notice").classList.contains("hidden")).toBe(true);
    }
  });

  test("Astra Re-review R4-3: level-only SSE disclosure frame matching revision preserves full disclosure signature and prevents destructive resync on subsequent HTTP status poll", async () => {
    const fullDisclosure = {
      level: "activity_plus_chat",
      includeRawStdout: false,
      includeRawFileContent: false,
      includeSubagentLogs: false,
      attachmentPolicy: "per_item_approve",
      redactPii: true,
    };
    const revision = 4;
    let eventsFetches = 0;
    let serverEvictedEarlyHistory = false;

    const h = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              disclosure: fullDisclosure,
              disclosureRevision: revision,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: ["src/app.ts"],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          const afterMatch = /afterSeq=(\d+)/.exec(url);
          const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
          eventsFetches += 1;
          // If a destructive resync ever occurs after initial boot, the early item would be lost!
          const allEvents = serverEvictedEarlyHistory
            ? [
                {
                  id: "ev_recent_only",
                  seq: 2,
                  kind: "activity",
                  ts: 2002,
                  payload: { toolName: "bash", summary: "Recent item", suppressedFields: [] },
                  redactions: { count: 0, categories: [] },
                },
              ]
            : [
                {
                  id: "ev_evicted_from_server",
                  seq: 1,
                  kind: "chat",
                  ts: 2001,
                  payload: {
                    role: "assistant",
                    speaker: { name: "Assistant", kind: "agent" },
                    text: "SYNTHETIC_RETAINED_HISTORY_ITEM",
                  },
                  redactions: { count: 0, categories: [] },
                },
                {
                  id: "ev_recent_only",
                  seq: 2,
                  kind: "activity",
                  ts: 2002,
                  payload: { toolName: "bash", summary: "Recent item", suppressedFields: [] },
                  redactions: { count: 0, categories: [] },
                },
              ];
          const events = allEvents.filter((e) => e.seq > afterSeq);
          const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events,
              nextCursor,
              disclosureLevel: fullDisclosure.level,
              disclosure: fullDisclosure,
              disclosureRevision: revision,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
            }),
          };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });

    // Step 1: HTTP /api/stream/status and initial backlog arrive BEFORE the first SSE disclosure frame
    h.api.setGuestAuth("g_sig_preserve", "tok_sig_preserve");
    h.api.enterLive();
    await new Promise((r) => setTimeout(r, 25));

    const sigAfterHttp = h.api.getState().lastDisclosureSignature;
    expect(sigAfterHttp).toContain('"includeSubagentLogs":false');
    expect(sigAfterHttp).toContain('"redactPii":true');
    expect(sigAfterHttp).toContain("|rev:4");
    expect(h.api.getState().received.map((e) => e.id)).toEqual(["ev_evicted_from_server", "ev_recent_only"]);

    const syncEpochBefore = h.api.getState().syncEpoch;
    const eventsFetchesBefore = eventsFetches;
    // Simulate server evicting seq 1 from its bounded window
    serverEvictedEarlyHistory = true;

    // Step 2: First SSE disclosure frame arrives carrying ONLY { level, allowedGuestViews, disclosureRevision: 4 }
    const es = h.createdEventSources[0]!;
    const emitSse = (type: string, data: unknown) => {
      const fns = es.listeners.get(type) ?? [];
      for (const fn of fns) fn({ data: JSON.stringify(data) });
    };
    emitSse("disclosure", {
      level: fullDisclosure.level,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
      disclosureRevision: revision,
    });

    // Full disclosure signature MUST be preserved (NOT downgraded to level-only)
    expect(h.api.getState().lastDisclosureSignature).toBe(sigAfterHttp);
    expect(h.api.getState().syncEpoch).toBe(syncEpochBefore);
    expect(h.api.getState().disclosureResyncPending).toBe(false);

    // Step 3: Second identical HTTP /api/stream/status poll arrives -> MUST NOT trigger destructive resync!
    await h.api.refreshStatus();
    await new Promise((r) => setTimeout(r, 25));

    expect(h.api.getState().syncEpoch).toBe(syncEpochBefore);
    expect(eventsFetches).toBe(eventsFetchesBefore);
    expect(h.api.getState().disclosureResyncPending).toBe(false);
    expect(h.api.getState().received.map((e) => e.id)).toEqual(["ev_evicted_from_server", "ev_recent_only"]);
    expect(h.getEl("g-feed").innerHTML).toContain("SYNTHETIC_RETAINED_HISTORY_ITEM");
  });

  test("Astra R5-2: disclosure resync merges revision-verified buffered SSE events evicted before the first backlog page without overflow and preserves overflow gap detection", async () => {
    const SERVER_RETENTION_LIMIT = 2000;

    // Case A: >server-retention events arrive while /api/stream/status is pending (no browser buffer overflow, 801 < 1,000).
    // Server evicts seq 101..500 before the first backlog page (501..900).
    // Browser MUST merge revision-verified buffered events 101..500 by membership instead of dropping <= snapshotMaxSeq!
    {
      const CASE_A_RETENTION = 400;
      let holdResyncStatus = false;
      let statusHeld = false;
      let releaseResyncStatus!: () => void;
      const resyncStatusHold = new Promise<void>((r) => {
        releaseResyncStatus = r;
      });
      let currentRev = 1;
      let serverMaxSeq = 100;

      const makeEv = (seq: number, opts?: { summaryOverride?: string; rawStdout?: string; goalText?: string }) => {
        if (opts?.goalText) {
          return {
            id: `ev_pre_evict_${seq}`,
            seq,
            kind: "goal_update",
            ts: 50_000 + seq,
            payload: { goal: opts.goalText },
            redactions: { count: 0, categories: [] },
          };
        }
        return {
          id: `ev_pre_evict_${seq}`,
          seq,
          kind: "activity",
          ts: 50_000 + seq,
          payload: {
            toolName: "bash",
            summary: opts?.summaryOverride ?? `Pre-eviction event ${seq}`,
            suppressedFields: [],
            ...(opts?.rawStdout ? { rawStdout: opts.rawStdout } : {}),
          },
          redactions: { count: 0, categories: [] },
        };
      };

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            if (holdResyncStatus && !statusHeld) {
              statusHeld = true;
              await resyncStatusHold;
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: currentRev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const afterMatch = /afterSeq=(\d+)/.exec(url);
            const limitMatch = /limit=(\d+)/.exec(url);
            const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
            const limit = limitMatch ? Number(limitMatch[1]) : 500;
            if (currentRev === 1) {
              const evs = afterSeq < 100 ? [makeEv(100)] : [];
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: evs,
                  nextCursor: 100,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                  disclosureRevision: 1,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            // Server only retains the latest 400 events (seq 501..900 when serverMaxSeq = 900)
            const minRetained = Math.max(101, serverMaxSeq - CASE_A_RETENTION + 1);
            const start = Math.max(afterSeq + 1, minRetained);
            const available = Math.max(0, serverMaxSeq - start + 1);
            const count = Math.min(limit, available);
            const events = Array.from({ length: count }, (_, idx) => {
              const seq = start + idx;
              if (seq === 600) return makeEv(seq, { summaryOverride: "AUTHORITATIVE_SNAPSHOT_600" });
              if (seq === 850) return makeEv(seq, { goalText: "LATEST_SNAPSHOT_GOAL_850" });
              return makeEv(seq);
            });
            const nextCursor = count > 0 ? start + count - 1 : afterSeq;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events,
                nextCursor,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_pre_evict", "tok_pre_evict");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 20));

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };
      emitSse("disclosure", {
        level: "activity_plus_chat",
        allowedGuestViews: ["all", "chat_only", "activity_only"],
        disclosureRevision: 1,
      });

      // Trigger disclosure resync for rev 2 via SSE disclosure event and hold /api/stream/status
      currentRev = 2;
      holdResyncStatus = true;
      emitSse("disclosure", {
        level: "activity_plus_chat",
        allowedGuestViews: ["all", "chat_only", "activity_only"],
        disclosureRevision: 2,
      });
      await new Promise((r) => setTimeout(r, 15));
      expect(statusHeld).toBe(true);
      expect(h.api.getState().disclosureResyncPending).toBe(true);

      // Stale rev-1 tagged event inside buffer MUST be rejected by revision verification
      emitSse("stream_event", {
        ...makeEv(99, { summaryOverride: "STALE_REV1_MUST_DROP" }),
        disclosureRevision: 1,
      });

      // Deliver 800 rev-2 events (seq 101..900) via SSE while /api/stream/status is still pending!
      // Browser buffer holds all 800 without overflow (cap is 1,000), while server evicts seq 101..500.
      serverMaxSeq = 900;
      for (let seq = 101; seq <= 900; seq += 1) {
        if (seq === 105) {
          emitSse("stream_event", makeEv(seq, { rawStdout: "SYNTHETIC_UNAUTHORIZED_STDOUT" }));
        } else if (seq === 120) {
          emitSse("stream_event", makeEv(seq, { goalText: "OLDER_EVICTED_GOAL_120" }));
        } else if (seq === 600) {
          emitSse("stream_event", makeEv(seq, { summaryOverride: "SSE_DUPLICATE_600" }));
        } else if (seq === 850) {
          emitSse("stream_event", makeEv(seq, { goalText: "LATEST_SNAPSHOT_GOAL_850" }));
        } else {
          emitSse("stream_event", makeEv(seq));
        }
      }
      // Also buffer one post-snapshot live event at seq 901
      emitSse("stream_event", makeEv(901));

      releaseResyncStatus();
      for (let i = 0; i < 40 && h.api.getState().disclosureResyncPending; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }

      const state = h.api.getState();
      expect(state.disclosureResyncPending).toBe(false);
      expect(state.feedGapNotice).toBeNull();
      expect(state.maxSeenSeq).toBe(901);
      // All 801 rev-2 events (seq 101..901) MUST be preserved in strict order!
      expect(state.received.length).toBe(801);
      expect(state.received[0]!.seq).toBe(101);
      expect(state.received[399]!.seq).toBe(500);
      expect(state.received[400]!.seq).toBe(501);
      expect(state.received[800]!.seq).toBe(901);
      // Stale rev-1 event 99 MUST NOT be present
      expect(state.received.find((e) => e.id === "ev_pre_evict_99")).toBeUndefined();
      // Evicted buffered event 105 MUST still be sanitized under current disclosure config
      const ev105 = state.received.find((e) => e.id === "ev_pre_evict_105")!;
      expect((ev105.payload as Record<string, unknown>).rawStdout).toBeUndefined();
      // Existing snapshot event 600 MUST keep snapshot's authoritative payload
      const ev600 = state.received.find((e) => e.id === "ev_pre_evict_600")!;
      expect((ev600.payload as Record<string, unknown>).summary).toBe("AUTHORITATIVE_SNAPSHOT_600");
      // Older evicted goal_update (seq 120) MUST NOT overwrite newer snapshot goal_update (seq 850)
      expect(h.getEl("g-goal").innerHTML).toContain("LATEST_SNAPSHOT_GOAL_850");
      expect(h.getEl("g-goal").innerHTML).not.toContain("OLDER_EVICTED_GOAL_120");
    }

    // Case B: >3,000 events arrive while resync backlog page 1 is pending -> browser buffer overflows at 1,000
    // (101..1100), overflow buckets record 1101..1300, and server only retains 1201..3200.
    // Buffered prefix 101..1100 MUST be preserved AND unrecoverable pre-snapshot gap 1101..1200 MUST be surfaced!
    {
      let holdFirstBacklogPage = false;
      let backlogHeld = false;
      let releaseFirstBacklogPage!: () => void;
      const backlogPageHold = new Promise<void>((r) => {
        releaseFirstBacklogPage = r;
      });
      let currentRev = 1;
      let serverMaxSeq = 100;

      const makeEv = (seq: number) => ({
        id: `ev_pre_ov_${seq}`,
        seq,
        kind: "activity",
        ts: 70_000 + seq,
        payload: { toolName: "bash", summary: `Pre-overflow event ${seq}`, suppressedFields: [] },
        redactions: { count: 0, categories: [] },
      });

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: currentRev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const afterMatch = /afterSeq=(\d+)/.exec(url);
            const limitMatch = /limit=(\d+)/.exec(url);
            const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
            const limit = limitMatch ? Number(limitMatch[1]) : 500;
            if (currentRev === 1) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: afterSeq < 100 ? [makeEv(100)] : [],
                  nextCursor: 100,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                  disclosureRevision: 1,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            if (holdFirstBacklogPage && !backlogHeld && afterSeq === 0) {
              backlogHeld = true;
              await backlogPageHold;
            }
            const minRetained = Math.max(101, serverMaxSeq - SERVER_RETENTION_LIMIT + 1);
            const start = Math.max(afterSeq + 1, minRetained);
            const available = Math.max(0, serverMaxSeq - start + 1);
            const count = Math.min(limit, available);
            const events = Array.from({ length: count }, (_, idx) => makeEv(start + idx));
            const nextCursor = count > 0 ? start + count - 1 : afterSeq;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events,
                nextCursor,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_pre_ov", "tok_pre_ov");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 20));

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      currentRev = 2;
      holdFirstBacklogPage = true;
      emitSse("disclosure", {
        level: "activity_plus_chat",
        allowedGuestViews: ["all", "chat_only", "activity_only"],
        disclosureRevision: 2,
      });
      await new Promise((r) => setTimeout(r, 15));
      expect(backlogHeld).toBe(true);

      // Browser buffers 101..1100 (1,000), overflows 1101..1300; server advances to 3200 (retaining 1201..3200)
      serverMaxSeq = 3200;
      for (let seq = 101; seq <= 1300; seq += 1) {
        emitSse("stream_event", makeEv(seq));
      }

      releaseFirstBacklogPage();
      for (let i = 0; i < 40 && h.api.getState().disclosureResyncPending; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }

      const state = h.api.getState();
      expect(state.disclosureResyncPending).toBe(false);
      // 101..1100 (1,000 buffered) + 1201..3200 (2,000 snapshot) = 3,000 retained
      expect(state.received.length).toBe(3000);
      expect(state.received[0]!.seq).toBe(101);
      expect(state.received[999]!.seq).toBe(1100);
      expect(state.received[1000]!.seq).toBe(1201);
      expect(state.received[2999]!.seq).toBe(3200);
      // Exact 100-event gap 1101..1200 surfaced!
      expect(state.feedGapNotice).toEqual({
        fromSeq: 1101,
        toSeq: 1200,
        missingCount: 100,
        minLost: 100,
        maxLost: 100,
        reason: "resync_overflow_gap",
      });
      expect(h.getEl("g-gap-notice").classList.contains("hidden")).toBe(false);
    }
  });

  test("Astra R5-3: delayed history-preview response cannot restore an invalidated previewId after pin rotation or disclosure change", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "peekfeed",
      tunnelAvailable: false,
    });

    let sessionsGen = 1;
    let holdPreview = true;
    let releaseStalePreview!: () => void;
    const stalePreviewHold = new Promise<void>((r) => {
      releaseStalePreview = r;
    });
    const previewRequests: Array<Record<string, unknown>> = [];
    const startRequests: Array<Record<string, unknown>> = [];

    const h = createPickerHarness({
      html,
      fetchImpl: async (url, init) => {
        const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
        if (url === "/api/launcher/active") return { ok: true, status: 200, json: async () => ({ active: false }) };
        if (url === "/api/launcher/consents") return { ok: true, status: 200, json: async () => ({ consents: [] }) };
        if (url === "/api/launcher/sessions") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ambiguous: false,
              focus: `pin_prev_g${sessionsGen}`,
              sessions: [
                {
                  id: "sess_prev_race",
                  pin: `pin_prev_g${sessionsGen}`,
                  identityHash: "ident_prev_race_1",
                  agent: "claude",
                  title: "Preview Race Session",
                  updatedAt: Date.now() - 1000,
                  matchesWorkspace: true,
                },
              ],
            }),
          };
        }
        if (url === "/api/launcher/preview") {
          previewRequests.push(body ?? {});
          if (holdPreview) {
            holdPreview = false;
            await stalePreviewHold;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                previewId: "prev_stale_g1",
                maxEventCount: 15,
                redactedSample: "stale sample from pin_prev_g1",
              }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              previewId: "prev_fresh_g2",
              maxEventCount: 18,
              redactedSample: "fresh sample from pin_prev_g2",
            }),
          };
        }
        if (url === "/api/launcher/start") {
          startRequests.push(body ?? {});
          if (body?.previewId === "prev_stale_g1") {
            return { ok: false, status: 409, json: async () => ({ error: "preview_mismatch" }) };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({ share: { shareId: "sh_prev_ok", shareUrl: "http://127.0.0.1:4321" } }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));
    expect(h.api.getState().pinnedSessionKey).toBe("pin_prev_g1");

    // 1. Issue preview request for pin_prev_g1 (held in flight)
    const genBeforeReq = h.api.getState().previewGeneration;
    const stalePreviewPromise = h.api.requestHistoryPreview();
    await new Promise((r) => setTimeout(r, 15));
    expect(previewRequests).toHaveLength(1);
    expect(previewRequests[0]!.pin).toBe("pin_prev_g1");

    // 2. While preview is pending, sessions refresh rotates pin_prev_g1 -> pin_prev_g2 (same inode)
    //    and invalidates history preview, advancing previewGeneration.
    sessionsGen = 2;
    await h.api.fetchSessions();
    expect(h.api.getState().pinnedSessionKey).toBe("pin_prev_g2");
    expect(h.api.getState().previewGeneration).toBeGreaterThan(genBeforeReq);
    expect(h.api.getState().approvedPreviewId).toBe("");

    // 3. Delayed preview response for pin_prev_g1 resolves -> MUST be discarded!
    releaseStalePreview();
    await stalePreviewPromise;

    expect(h.api.getState().approvedPreviewId).toBe("");
    expect(h.api.getState().previewData).toBeNull();
    expect(h.api.getState().selectedOptions.shareAll).toBe(false);
    expect(h.api.getState().isBusy).toBe(false);

    // 4. Subsequent preview request for pin_prev_g2 succeeds and starts cleanly without 409 preview_mismatch
    await h.api.requestHistoryPreview();
    expect(previewRequests).toHaveLength(2);
    expect(previewRequests[1]!.pin).toBe("pin_prev_g2");
    expect(h.api.getState().approvedPreviewId).toBe("prev_fresh_g2");
    expect(h.api.getState().previewData).not.toBeNull();

    const applyBtn = makeFakeEl("button");
    applyBtn.setAttribute("data-apply-preview", "1");
    h.dispatchDocClick(applyBtn);
    expect(h.api.getState().selectedOptions.shareAll).toBe(true);

    await h.api.startShare({ kind: "discovered", id: "sess_prev_race", pin: "pin_prev_g2" }, "shutter");
    expect(startRequests).toHaveLength(1);
    expect(startRequests[0]!.previewId).toBe("prev_fresh_g2");
    expect(h.api.getState().activeShare?.shareId).toBe("sh_prev_ok");
  });

  test("Astra R5-4: bind polling allows only one outstanding request per nonce and schedules next poll only after settlement so a 404 cannot race a pending match", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "peekfeed",
      tunnelAvailable: false,
    });

    let bindPollCount = 0;
    let nonceConsumed = false;
    let releasePoll1!: () => void;
    const poll1Hold = new Promise<void>((r) => {
      releasePoll1 = r;
    });
    let releasePoll2!: () => void;
    const poll2Hold = new Promise<void>((r) => {
      releasePoll2 = r;
    });

    const h = createPickerHarness({
      html,
      useFakeTimeouts: true,
      fetchImpl: async (url) => {
        if (url === "/api/launcher/active") return { ok: true, status: 200, json: async () => ({ active: false }) };
        if (url === "/api/launcher/consents") return { ok: true, status: 200, json: async () => ({ consents: [] }) };
        if (url === "/api/launcher/sessions") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ambiguous: true,
              ambiguousPins: ["pin_a", "pin_b"],
              sessions: [
                { id: "sess_a", pin: "pin_a", identityHash: "ident_a", agent: "claude", title: "Alpha", updatedAt: Date.now() - 1000, matchesWorkspace: true },
                { id: "sess_b", pin: "pin_b", identityHash: "ident_b", agent: "codex", title: "Beta", updatedAt: Date.now() - 2000, matchesWorkspace: true },
              ],
            }),
          };
        }
        if (url === "/api/launcher/bind") {
          return { ok: true, status: 200, json: async () => ({ nonce: "pf-bind-serial", command: "echo pf-bind-serial" }) };
        }
        if (url === "/api/launcher/bind/pf-bind-serial") {
          bindPollCount += 1;
          // Server consumes the nonce on match; any concurrent poll after consumption returns 404!
          if (nonceConsumed) {
            return { ok: false, status: 404, json: async () => ({ error: "nonce_not_found" }) };
          }
          if (bindPollCount === 1) {
            await poll1Hold;
            return { ok: true, status: 200, json: async () => ({ matched: false, status: "pending" }) };
          }
          // Poll #2 consumes the nonce on the server immediately, then response is delayed in transit
          nonceConsumed = true;
          await poll2Hold;
          return {
            ok: true,
            status: 200,
            json: async () => ({ matched: true, status: "matched", pin: "pin_b", identityHash: "ident_b" }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));
    const intervalsBeforeBind = h.intervalCallbacks.length;
    h.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 25));

    // Must schedule via chained setTimeout (1500ms), NOT setInterval!
    expect(h.intervalCallbacks.length).toBe(intervalsBeforeBind);
    expect(h.api.getState().activeNonce).toBe("pf-bind-serial");
    const bindTimers1 = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 1500);
    expect(bindTimers1).toHaveLength(1);
    expect(h.getEl("nonce-wait-badge").classList.contains("hidden")).toBe(false);

    // Fire timeout #1 -> starts poll #1 (held pending)
    const [timerId1, timerEntry1] = bindTimers1[0]!;
    h.timeoutCallbacks.delete(timerId1);
    timerEntry1.fn();
    await new Promise((r) => setTimeout(r, 10));

    expect(bindPollCount).toBe(1);
    expect(h.api.getState().noncePollInFlightGen).toBe(h.api.getState().bindGeneration);
    // While poll #1 is pending, NO next 1500ms timeout is scheduled yet!
    expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 1500)).toHaveLength(0);
    // Calling pollNonceBind() again while poll #1 is in flight MUST be ignored (single outstanding poll)
    await h.api.pollNonceBind();
    expect(bindPollCount).toBe(1);

    // Settle poll #1 (pending) -> NOW next 1500ms timeout is scheduled!
    releasePoll1();
    await new Promise((r) => setTimeout(r, 15));
    expect(h.api.getState().noncePollInFlightGen).toBeNull();
    const bindTimers2 = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 1500);
    expect(bindTimers2).toHaveLength(1);

    // Fire timeout #2 -> starts poll #2 which consumes the nonce on the server and is delayed in transit
    const [timerId2, timerEntry2] = bindTimers2[0]!;
    h.timeoutCallbacks.delete(timerId2);
    timerEntry2.fn();
    await new Promise((r) => setTimeout(r, 10));

    expect(bindPollCount).toBe(2);
    expect(nonceConsumed).toBe(true);
    // No next timeout scheduled AND concurrent poll attempt is blocked -> no 404 can race poll #2!
    expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 1500)).toHaveLength(0);
    await h.api.pollNonceBind();
    expect(bindPollCount).toBe(2);

    // Release poll #2's valid match -> cleanly adopts pin_b, stops polling, schedules no further timer
    releasePoll2();
    await new Promise((r) => setTimeout(r, 20));
    expect(h.api.getState().explicitlySelectedKey).toBe("pin_b");
    expect(h.api.getState().pinnedSessionKey).toBe("pin_b");
    expect(h.api.getState().activeNonce).toBeNull();
    expect(h.api.getState().noncePollInFlightGen).toBeNull();
    expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 1500)).toHaveLength(0);
    expect(h.getEl("nonce-status-text").textContent).toBe("対象セッションを特定しました。");
  });

  test("Astra R6-1: interleaved mixed-kind evicted sequences report exact missing count without double-counting across buckets", async () => {
    const SERVER_RETENTION_LIMIT = 2000;

    const runMixedKindEvictionCase = async (opts: {
      targetLevel: "activity_plus_chat" | "activity_only";
      overflowSeqs: Array<{ seq: number; kind: "activity" | "chat" }>;
      serverMaxSeq: number;
      minRetainedSeq: number;
    }) => {
      let holdFirstBacklogPage = false;
      let backlogHeld = false;
      let releaseFirstBacklogPage!: () => void;
      const backlogPageHold = new Promise<void>((r) => {
        releaseFirstBacklogPage = r;
      });
      let currentRev = 1;
      const kindBySeq = new Map<number, "activity" | "chat">();
      for (const item of opts.overflowSeqs) {
        kindBySeq.set(item.seq, item.kind);
      }

      const makeEv = (seq: number, kindOverride?: "activity" | "chat") => {
        const kind = kindOverride ?? kindBySeq.get(seq) ?? "activity";
        if (kind === "chat") {
          return {
            id: `ev_mix_${seq}`,
            seq,
            kind: "chat",
            ts: 80_000 + seq,
            payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: `Mixed chat ${seq}` },
            redactions: { count: 0, categories: [] },
          };
        }
        return {
          id: `ev_mix_${seq}`,
          seq,
          kind: "activity",
          ts: 80_000 + seq,
          payload: { toolName: "bash", summary: `Mixed activity ${seq}`, suppressedFields: [] },
          redactions: { count: 0, categories: [] },
        };
      };

      const allowedViews =
        opts.targetLevel === "activity_only"
          ? ["activity_only"]
          : ["all", "chat_only", "activity_only"];

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: opts.targetLevel, includeRawStdout: false },
                disclosureRevision: currentRev,
                allowedGuestViews: allowedViews,
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const afterMatch = /afterSeq=(\d+)/.exec(url);
            const limitMatch = /limit=(\d+)/.exec(url);
            const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
            const limit = limitMatch ? Number(limitMatch[1]) : 500;
            if (currentRev === 1) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: afterSeq < 1 ? [makeEv(1, "activity")] : [],
                  nextCursor: 1,
                  disclosureLevel: opts.targetLevel,
                  disclosure: { level: opts.targetLevel, includeRawStdout: false },
                  disclosureRevision: 1,
                  allowedGuestViews: allowedViews,
                }),
              };
            }
            if (holdFirstBacklogPage && !backlogHeld && afterSeq === 0) {
              backlogHeld = true;
              await backlogPageHold;
            }
            const start = Math.max(afterSeq + 1, opts.minRetainedSeq);
            const events = [];
            let lastCursor = afterSeq;
            for (let s = start; s <= opts.serverMaxSeq && events.length < limit; s += 1) {
              const ev = makeEv(s);
              if (opts.targetLevel === "activity_only" && ev.kind === "chat") {
                lastCursor = s;
                continue;
              }
              events.push(ev);
              lastCursor = s;
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events,
                nextCursor: lastCursor,
                disclosureLevel: opts.targetLevel,
                disclosure: { level: opts.targetLevel, includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: allowedViews,
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_mix_evict", "tok_mix_evict");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 20));

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      currentRev = 2;
      holdFirstBacklogPage = true;
      emitSse("disclosure", {
        level: opts.targetLevel,
        allowedGuestViews: allowedViews,
        disclosureRevision: 2,
      });
      await new Promise((r) => setTimeout(r, 15));
      expect(backlogHeld).toBe(true);

      // Fill the 1,000-event browser resync live buffer (seq 2..1001)
      for (let seq = 2; seq <= 1001; seq += 1) {
        emitSse("stream_event", makeEv(seq, "activity"));
      }
      // Emit overflow events with exact requested interleaved kinds
      for (const item of opts.overflowSeqs) {
        emitSse("stream_event", makeEv(item.seq, item.kind));
      }

      releaseFirstBacklogPage();
      for (let i = 0; i < 60 && h.api.getState().disclosureResyncPending; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      return h;
    };

    // Case A: activity(1002), chat(1003), activity(1004) evicted before firstReturnedSeq=1005.
    // Must report EXACTLY 3 missing (1002..1004), NOT 4 (3 for activity + 1 for chat)!
    {
      const h = await runMixedKindEvictionCase({
        targetLevel: "activity_plus_chat",
        overflowSeqs: [
          { seq: 1002, kind: "activity" },
          { seq: 1003, kind: "chat" },
          { seq: 1004, kind: "activity" },
          { seq: 1005, kind: "activity" },
          { seq: 1006, kind: "chat" },
        ],
        minRetainedSeq: 1005,
        serverMaxSeq: 1005 + SERVER_RETENTION_LIMIT - 1,
      });
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1002,
        toSeq: 1004,
        missingCount: 3,
        minLost: 3,
        maxLost: 3,
        reason: "resync_overflow_gap",
      });
      const gapBar = h.getEl("g-gap-notice");
      expect(gapBar.classList.contains("hidden")).toBe(false);
      expect(gapBar.getAttribute("data-gap-count")).toBe("3");
      expect(h.getEl("g-gap-notice-text").textContent).toContain("1002〜1004");
      expect(h.getEl("g-gap-notice-text").textContent).toContain("3件");
    }

    // Case B: Under activity_only, disallowed chat(1003) between activity(1002) and activity(1004)
    // must NOT be counted as missing -> reports 2 missing (1002, 1004), not 3!
    {
      const h = await runMixedKindEvictionCase({
        targetLevel: "activity_only",
        overflowSeqs: [
          { seq: 1002, kind: "activity" },
          { seq: 1003, kind: "chat" },
          { seq: 1004, kind: "activity" },
          { seq: 1005, kind: "activity" },
        ],
        minRetainedSeq: 1005,
        serverMaxSeq: 1005 + SERVER_RETENTION_LIMIT - 1,
      });
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1002,
        toSeq: 1004,
        missingCount: 2,
        minLost: 2,
        maxLost: 2,
        reason: "resync_overflow_gap",
      });
      expect(h.getEl("g-gap-notice").getAttribute("data-gap-count")).toBe("2");
    }

    // Case C: Large alternating mixed-kind overflow exceeding per-bucket range compaction cap (>512 runs per kind).
    // 1,200 alternating events (seq 1002..2201: 600 activity + 600 chat) evicted before firstReturnedSeq=2202.
    {
      const overflowSeqs: Array<{ seq: number; kind: "activity" | "chat" }> = [];
      for (let seq = 1002; seq <= 2501; seq += 1) {
        overflowSeqs.push({ seq, kind: seq % 2 === 0 ? "activity" : "chat" });
      }
      const h = await runMixedKindEvictionCase({
        targetLevel: "activity_plus_chat",
        overflowSeqs,
        minRetainedSeq: 2202,
        serverMaxSeq: 2202 + SERVER_RETENTION_LIMIT - 1,
      });
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1002,
        toSeq: 2201,
        missingCount: 1200,
        minLost: 1200,
        maxLost: 1200,
        reason: "resync_overflow_gap",
      });
      expect(h.getEl("g-gap-notice").getAttribute("data-gap-count")).toBe("1200");
    }
  });

  test("Astra R8-1: stalled bearer refresh (hanging headers or hanging body) times out, cleans up timer, unblocks Stop Share, and handles post-rotation 401 cleanly", async () => {
    const html = renderLauncherPickerHtml({
      bootstrapMode: true,
      workspaceName: "stalled-refresh-ws",
      tunnelAvailable: false,
    });

    const runStalledRefreshScenario = async (mode: "hanging_headers" | "hanging_body" | "hanging_body_rotated_401") => {
      let currentValidBearer = "sess_tok_initial";
      let stopCalls = 0;
      let capturedRefreshSignal: AbortSignal | undefined;
      let activeOnServer = true;

      const h = createPickerHarness({
        html,
        hash: "#bootstrap=boot_stalled_1",
        useFakeTimeouts: true,
        fetchImpl: async (url, init) => {
          const authHeader = (init?.headers as Record<string, string> | undefined)?.["Authorization"] ?? "";
          if (url === "/api/launcher/bootstrap") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                sessionBearer: currentValidBearer,
                expiresAt: Date.now() + 30_000, // Within 120s refresh window
              }),
            };
          }
          if (url === "/api/launcher/active") {
            return {
              ok: true,
              status: 200,
              json: async () =>
                activeOnServer
                  ? {
                      active: true,
                      share: {
                        shareId: "sh_stalled_1",
                        localUrl: "http://127.0.0.1:4321",
                        title: "stalled-refresh-ws",
                        agent: "workspace",
                        tunnelActive: false,
                        disclosureLevel: "activity_plus_chat",
                        admissionMode: "manual",
                        expiresAt: Date.now() + 3_600_000,
                      },
                    }
                  : { active: false },
            };
          }
          if (url === "/api/launcher/sessions") {
            return { ok: true, status: 200, json: async () => ({ sessions: [] }) };
          }
          if (url === "/api/launcher/consents") {
            return { ok: true, status: 200, json: async () => ({ consents: [] }) };
          }
          if (url === "/api/launcher/refresh") {
            capturedRefreshSignal = init?.signal ?? undefined;
            if (mode === "hanging_headers") {
              return await new Promise<never>(() => {});
            }
            if (mode === "hanging_body_rotated_401") {
              currentValidBearer = "sess_tok_rotated_lost";
            }
            return {
              ok: true,
              status: 200,
              json: () => new Promise<never>(() => {}),
            };
          }
          if (url === "/api/host/shares/sh_stalled_1/stop") {
            stopCalls += 1;
            if (authHeader !== `Bearer ${currentValidBearer}`) {
              return { ok: false, status: 401, json: async () => ({ error: "Unauthorized" }) };
            }
            activeOnServer = false;
            return { ok: true, status: 200, json: async () => ({ ok: true }) };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      for (let i = 0; i < 20 && !h.api.getState().activeShare; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(h.api.getState().authState).toBe("ready");
      expect(h.api.getState().activeShare).not.toBeNull();
      expect(h.api.getState().isBusy).toBe(false);

      const refreshPromise = h.api.maybeRefreshBearer();
      await new Promise((r) => setTimeout(r, 10));

      expect(capturedRefreshSignal).toBeDefined();
      expect(capturedRefreshSignal!.aborted).toBe(false);
      const refreshTimers = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 5000);
      expect(refreshTimers).toHaveLength(1);

      h.getEl("btn-stop-share").click();
      await new Promise((r) => setTimeout(r, 10));
      expect(h.api.getState().isBusy).toBe(true);
      expect(stopCalls).toBe(0);

      const [timerId, timerEntry] = refreshTimers[0]!;
      h.timeoutCallbacks.delete(timerId);
      timerEntry.fn();

      await refreshPromise;
      for (let i = 0; i < 20 && h.api.getState().isBusy; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }

      expect(capturedRefreshSignal!.aborted).toBe(true);
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 5000)).toHaveLength(0);
      expect(stopCalls).toBe(1);
      expect(h.api.getState().isBusy).toBe(false);

      return { h, activeOnServer };
    };

    // Case 1A: Hanging headers, server did not rotate -> Stop Share succeeds cleanly
    {
      const { h, activeOnServer } = await runStalledRefreshScenario("hanging_headers");
      expect(activeOnServer).toBe(false);
      expect(h.api.getState().authState).toBe("ready");
      expect(h.api.getState().activeShare).toBeNull();
    }

    // Case 1B: Hanging body, server did not rotate -> Stop Share succeeds cleanly
    {
      const { h, activeOnServer } = await runStalledRefreshScenario("hanging_body");
      expect(activeOnServer).toBe(false);
      expect(h.api.getState().authState).toBe("ready");
      expect(h.api.getState().activeShare).toBeNull();
    }

    // Case 1C: Hanging body after server already rotated token -> Stop Share gets 401 -> clean reauth state, NOT stuck busy
    {
      const { h } = await runStalledRefreshScenario("hanging_body_rotated_401");
      expect(h.api.getState().authState).toBe("reauth_needed");
      expect(h.api.getState().sessionBearer).toBe("");
      expect(h.api.getState().isBusy).toBe(false);
      expect(h.getEl("state-reauth").classList.contains("hidden")).toBe(false);
    }
  });

  test("Astra R8-3: SubagentTracker.getTree preserves multi-node cycles with descendants and handles deep linear chains in O(N)", () => {
    const collectIds = (tracks: Array<{ childId: string; children: unknown[] }>): string[] => {
      const ids: string[] = [];
      const stack = [...tracks].reverse();
      while (stack.length > 0) {
        const cur = stack.pop()!;
        ids.push(cur.childId);
        const kids = cur.children as Array<{ childId: string; children: unknown[] }>;
        for (let i = kids.length - 1; i >= 0; i -= 1) {
          stack.push(kids[i]!);
        }
      }
      return ids;
    };

    const makeSubagentEv = (
      seq: number,
      ts: number,
      childId: string,
      parentChildId: string | undefined,
      title: string,
      status: SubagentStatus = "running",
    ) => ({
      id: `sub-ev-${seq}`,
      seq,
      ts,
      kind: "subagent_summary" as const,
      redactions: { count: 0, categories: [] },
      payload: {
        parentEventId: "root-ev",
        childId,
        ...(parentChildId !== undefined ? { parentChildId } : {}),
        title,
        status,
        touchedFiles: [],
        logsHidden: true,
      },
    });

    // (a) 2-node cycle A <-> B with descendant C attached to B (including C having an earlier startedAt than A/B)
    {
      const tracker = new SubagentTracker();
      tracker.applyProjectedEvent(makeSubagentEv(1, 200, "node-a", "node-b", "Cycle A", "running"));
      tracker.applyProjectedEvent(makeSubagentEv(2, 300, "node-b", "node-a", "Cycle B", "running"));
      tracker.applyProjectedEvent(makeSubagentEv(3, 100, "node-c", "node-b", "Descendant C", "done"));

      const tree = tracker.getTree();
      expect(tree).toHaveLength(1);
      expect(tree[0]!.childId).toBe("node-a");
      expect(tree[0]!.children).toHaveLength(1);
      expect(tree[0]!.children[0]!.childId).toBe("node-b");
      expect(tree[0]!.children[0]!.children).toHaveLength(1);
      expect(tree[0]!.children[0]!.children[0]!.childId).toBe("node-c");
      expect(tree[0]!.children[0]!.children[0]!.children).toEqual([]);
      expect(collectIds(tree)).toEqual(["node-a", "node-b", "node-c"]);
    }

    // (b) 3-node cycle A -> B -> C -> A
    {
      const tracker = new SubagentTracker();
      tracker.applyProjectedEvent(makeSubagentEv(1, 10, "c-a", "c-c", "Node A", "running"));
      tracker.applyProjectedEvent(makeSubagentEv(2, 20, "c-b", "c-a", "Node B", "running"));
      tracker.applyProjectedEvent(makeSubagentEv(3, 30, "c-c", "c-b", "Node C", "running"));

      const tree = tracker.getTree();
      expect(tree).toHaveLength(1);
      expect(tree[0]!.childId).toBe("c-a");
      expect(tree[0]!.children[0]!.childId).toBe("c-b");
      expect(tree[0]!.children[0]!.children[0]!.childId).toBe("c-c");
      expect(tree[0]!.children[0]!.children[0]!.children).toEqual([]);
      expect(collectIds(tree)).toEqual(["c-a", "c-b", "c-c"]);
    }

    // (c) Deep valid linear chain (1,500 nodes) runs cleanly in O(N) without stack overflow or O(N^2) blowup
    {
      const depth = 1500;
      const tracker = new SubagentTracker();
      for (let i = 0; i < depth; i += 1) {
        tracker.applyProjectedEvent(
          makeSubagentEv(
            i + 1,
            1000 + i,
            `chain-${i}`,
            i === 0 ? undefined : `chain-${i - 1}`,
            `Step ${i}`,
            "done",
          ),
        );
      }

      const startMs = performance.now();
      const tree = tracker.getTree();
      const elapsedMs = performance.now() - startMs;

      expect(tree).toHaveLength(1);
      expect(() => JSON.stringify({ subagents: tree })).not.toThrow();

      let maxObservedDepth = 0;
      const flat: Array<{ childId: string; parentChildId?: string }> = [];
      const stack: Array<{ node: (typeof tree)[number]; level: number }> = [{ node: tree[0]!, level: 1 }];
      while (stack.length > 0) {
        const { node, level } = stack.pop()!;
        if (level > maxObservedDepth) maxObservedDepth = level;
        flat.push({ childId: node.childId, parentChildId: node.parentChildId });
        for (let i = node.children.length - 1; i >= 0; i -= 1) {
          stack.push({ node: node.children[i]!, level: level + 1 });
        }
      }
      expect(maxObservedDepth).toBeLessThanOrEqual(MAX_SUBAGENT_TREE_DEPTH);
      expect(flat).toHaveLength(depth);
      expect(flat[0]).toEqual({ childId: "chain-0", parentChildId: undefined });
      expect(flat[depth - 1]).toEqual({ childId: `chain-${depth - 1}`, parentChildId: `chain-${depth - 2}` });
      expect(elapsedMs).toBeLessThan(1000);
    }
  });

  test("Astra R8-4: overflow recovery does not hide missing seq between same-record updates and unions overlapping multi-kind gap ranges", async () => {
    const fullDisclosure = {
      level: "activity_plus_chat",
      includeRawStdout: false,
      includeRawFileContent: false,
      includeSubagentLogs: false,
      redactPii: false,
      attachmentPolicy: "summary_only",
    };

    // Case 4A: Same record updated at seq 1002 (buffered) and seq 1004 (returned by catch-up),
    // while unrelated seq 1003 overflowed and was evicted by the server before catch-up.
    // Seq 1003 MUST still be reported missing (not hidden by [firstSeq=1002, latestSeq=1004]).
    {
      const html = renderGuestUiHtml({ shareUrl: "https://example.test/s" });
      let currentRev = 1;
      const initialBacklogEvents: Array<Record<string, unknown>> = [
        { id: "ev-1", seq: 1, ts: 1001, kind: "chat", payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "init-1" } },
        { id: "ev-2", seq: 2, ts: 1002, kind: "chat", payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "init-2" } },
      ];
      let catchUpServerEvents: Array<Record<string, unknown>> | null = null;
      let holdFirstBacklogPage = false;
      let releaseFirstBacklogPage = () => {};
      let backlogHeld = false;

      const h = createGuestHarness({
        html,
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            const activeList = catchUpServerEvents ?? initialBacklogEvents;
            const latestSeq = activeList.length > 0 ? Number(activeList[activeList.length - 1]!.seq) : 0;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                remainingMs: 3_600_000,
                viewerCount: 1,
                disclosure: fullDisclosure,
                disclosureRevision: currentRev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                latestSeq,
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const parsed = new URL(url, "https://example.test");
            const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0");
            const limit = Number(parsed.searchParams.get("limit") ?? "500");
            let sourceEvents = initialBacklogEvents;
            if (holdFirstBacklogPage) {
              holdFirstBacklogPage = false;
              backlogHeld = true;
              await new Promise<void>((resolve) => {
                releaseFirstBacklogPage = resolve;
              });
              sourceEvents = initialBacklogEvents;
            } else if (catchUpServerEvents !== null && afterSeq > 0) {
              sourceEvents = catchUpServerEvents;
            }
            const matching = sourceEvents.filter((ev) => Number(ev.seq) > afterSeq);
            const slice = matching.slice(0, limit);
            const nextCursor = slice.length > 0 ? Number(slice[slice.length - 1]!.seq) : afterSeq;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: slice,
                nextCursor,
                hasMore: matching.length > slice.length,
                disclosure: fullDisclosure,
                disclosureLevel: "activity_plus_chat",
                disclosureRevision: currentRev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_gap_span", "tok_gap_span");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 20));

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      currentRev = 2;
      holdFirstBacklogPage = true;
      emitSse("disclosure", {
        level: "activity_plus_chat",
        allowedGuestViews: ["all", "chat_only", "activity_only"],
        disclosureRevision: 2,
      });
      await new Promise((r) => setTimeout(r, 15));
      expect(backlogHeld).toBe(true);

      const emittedBurst: Array<Record<string, unknown>> = [];
      for (let seq = 3; seq <= 1004; seq += 1) {
        const ev =
          seq === 1002
            ? { id: "shared-rec", seq: 1002, ts: 2002, kind: "chat", payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "v1" } }
            : seq === 1004
              ? { id: "shared-rec", seq: 1004, ts: 2004, kind: "chat", payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "v2" } }
              : { id: `ev-${seq}`, seq, ts: 1000 + seq, kind: "chat", payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: `m-${seq}` } };
        emittedBurst.push(ev);
        emitSse("stream_event", ev);
      }

      catchUpServerEvents = [emittedBurst[emittedBurst.length - 1]!];
      releaseFirstBacklogPage();

      for (let i = 0; i < 40 && h.api.getState().disclosureResyncPending; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }

      const state = h.api.getState();
      expect(state.disclosureResyncPending).toBe(false);
      const sharedRec = state.received.find((e) => e.id === "shared-rec") as
        | { firstSeq?: number; latestSeq?: number; seq?: number }
        | undefined;
      expect(sharedRec).toBeDefined();
      expect(sharedRec!.firstSeq).toBe(1002);
      expect(sharedRec!.latestSeq).toBe(1004);
      expect(state.feedGapNotice).toEqual({
        fromSeq: 1003,
        toSeq: 1003,
        missingCount: 1,
        minLost: 1,
        maxLost: 1,
        reason: "resync_overflow_gap",
      });
      const gapBar = h.getEl("g-gap-notice");
      expect(gapBar.classList.contains("hidden")).toBe(false);
      expect(gapBar.getAttribute("data-gap-from")).toBe("1003");
      expect(gapBar.getAttribute("data-gap-to")).toBe("1003");
      expect(gapBar.getAttribute("data-gap-count")).toBe("1");
    }

    // Case 4B: Interleaved event kinds (chat, activity, file_change) with overlapping overflow ranges
    // evicted before initialFirstReturnedSeq -> missingCount MUST equal exact union cardinality (100), not 297!
    {
      const html = renderGuestUiHtml({ shareUrl: "https://example.test/s" });
      let currentRev = 1;
      let serverMaxSeq = 100;
      const serverCapacity = 2000;
      let holdFirstBacklogPage = false;
      let releaseFirstBacklogPage = () => {};
      let backlogHeld = false;

      const makeInterleavedEv = (seq: number) => {
        const mod = seq % 3;
        if (mod === 0) {
          return {
            id: `ev-${seq}`,
            seq,
            ts: 1000 + seq,
            kind: "chat",
            payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: `chat-${seq}` },
          };
        }
        if (mod === 1) {
          return {
            id: `ev-${seq}`,
            seq,
            ts: 1000 + seq,
            kind: "activity",
            payload: { toolName: "shell", summary: `act-${seq}`, suppressedFields: [] },
          };
        }
        return {
          id: `ev-${seq}`,
          seq,
          ts: 1000 + seq,
          kind: "file_change",
          payload: { filePath: `src/f-${seq}.ts`, changeType: "modify", suppressedFields: [] },
        };
      };

      const h = createGuestHarness({
        html,
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                remainingMs: 3_600_000,
                viewerCount: 1,
                disclosure: fullDisclosure,
                disclosureRevision: currentRev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                latestSeq: serverMaxSeq,
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            if (holdFirstBacklogPage) {
              holdFirstBacklogPage = false;
              backlogHeld = true;
              await new Promise<void>((resolve) => {
                releaseFirstBacklogPage = resolve;
              });
            }
            const parsed = new URL(url, "https://example.test");
            const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0");
            const limit = Number(parsed.searchParams.get("limit") ?? "500");
            const minRetained = Math.max(1, serverMaxSeq - serverCapacity + 1);
            const start = Math.max(minRetained, afterSeq + 1);
            const slice: Array<Record<string, unknown>> = [];
            for (let s = start; s <= serverMaxSeq && slice.length < limit; s += 1) {
              slice.push(makeInterleavedEv(s));
            }
            const nextCursor = slice.length > 0 ? Number(slice[slice.length - 1]!.seq) : afterSeq;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: slice,
                nextCursor,
                hasMore: nextCursor < serverMaxSeq,
                disclosure: fullDisclosure,
                disclosureLevel: "activity_plus_chat",
                disclosureRevision: currentRev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_gap_union", "tok_gap_union");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 20));

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      currentRev = 2;
      holdFirstBacklogPage = true;
      emitSse("disclosure", {
        level: "activity_plus_chat",
        allowedGuestViews: ["all", "chat_only", "activity_only"],
        disclosureRevision: 2,
      });
      await new Promise((r) => setTimeout(r, 15));
      expect(backlogHeld).toBe(true);

      serverMaxSeq = 3200;
      for (let seq = 101; seq <= 1300; seq += 1) {
        emitSse("stream_event", makeInterleavedEv(seq));
      }

      releaseFirstBacklogPage();
      for (let i = 0; i < 40 && h.api.getState().disclosureResyncPending; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }

      const state = h.api.getState();
      expect(state.disclosureResyncPending).toBe(false);
      expect(state.feedGapNotice).toEqual({
        fromSeq: 1101,
        toSeq: 1200,
        missingCount: 100,
        minLost: 100,
        maxLost: 100,
        reason: "resync_overflow_gap",
      });
      const gapBar = h.getEl("g-gap-notice");
      expect(gapBar.classList.contains("hidden")).toBe(false);
      expect(gapBar.getAttribute("data-gap-from")).toBe("1101");
      expect(gapBar.getAttribute("data-gap-to")).toBe("1200");
      expect(gapBar.getAttribute("data-gap-count")).toBe("100");
    }
  });

  test("Astra R8-5: merged same-ID updates at seq 1001 and 1003 do not erase missing seq 1002 on pre-snapshot gap, and compacted >512 disjoint activity runs never count retained backlog-start events", async () => {
    // Case 5A: Pre-snapshot gap path — buffered updates to the same event ID at seq 1001 and 1003 merge into
    // { firstSeq: 1001, latestSeq: 1003 } before preSnapshotCovered runs, while seq 1002 (different ID)
    // overflows and is evicted before initialFirstReturnedSeq=1004.
    {
      let holdInitialBacklog = false;
      let initialBacklogHeld = false;
      let releaseInitialBacklog!: () => void;
      const initialBacklogHold = new Promise<void>((r) => {
        releaseInitialBacklog = r;
      });
      let currentRev = 1;

      const makeEv = (seq: number, idOverride?: string) => ({
        id: idOverride ?? `ev_r8_5a_${seq}`,
        seq,
        kind: "activity",
        ts: 95_000 + seq,
        payload: { toolName: "bash", summary: `Pre-gap activity ${seq}`, suppressedFields: [] },
        redactions: { count: 0, categories: [] },
      });

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: currentRev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const afterMatch = /afterSeq=(\d+)/.exec(url);
            const limitMatch = /limit=(\d+)/.exec(url);
            const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
            const limit = limitMatch ? Number(limitMatch[1]) : 500;
            if (currentRev === 1) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: afterSeq < 1 ? [makeEv(1)] : [],
                  nextCursor: 1,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                  disclosureRevision: 1,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            if (holdInitialBacklog && !initialBacklogHeld && afterSeq === 0) {
              initialBacklogHeld = true;
              await initialBacklogHold;
            }
            const start = Math.max(afterSeq + 1, 1004);
            const serverMax = 1503;
            const events = [];
            let lastCursor = afterSeq;
            for (let s = start; s <= serverMax && events.length < limit; s += 1) {
              events.push(makeEv(s));
              lastCursor = s;
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events,
                nextCursor: lastCursor,
                hasMore: lastCursor < serverMax,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_r8_5a", "tok_r8_5a");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 20));

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      currentRev = 2;
      holdInitialBacklog = true;
      emitSse("disclosure", {
        level: "activity_plus_chat",
        allowedGuestViews: ["all", "chat_only", "activity_only"],
        disclosureRevision: 2,
      });
      await new Promise((r) => setTimeout(r, 15));
      expect(initialBacklogHeld).toBe(true);

      // Fill the 1,000-event browser buffer with 3..1000 (998 events) + 1001 ("ev_shared_pre") + 1003 ("ev_shared_pre")
      for (let seq = 3; seq <= 1000; seq += 1) {
        emitSse("stream_event", makeEv(seq));
      }
      emitSse("stream_event", makeEv(1001, "ev_shared_pre"));
      emitSse("stream_event", makeEv(1003, "ev_shared_pre"));
      // 1,001st SSE event overflows: seq 1002 ("ev_missing_pre_1002") is evicted before initialFirstReturnedSeq=1004
      emitSse("stream_event", makeEv(1002, "ev_missing_pre_1002"));

      releaseInitialBacklog();
      for (let i = 0; i < 60 && h.api.getState().disclosureResyncPending; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }
      expect(h.api.getState().disclosureResyncPending).toBe(false);

      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1002,
        toSeq: 1002,
        missingCount: 1,
        minLost: 1,
        maxLost: 1,
        reason: "resync_overflow_gap",
      });
      expect(h.getEl("g-gap-notice").classList.contains("hidden")).toBe(false);
      expect(h.getEl("g-gap-notice").getAttribute("data-gap-count")).toBe("1");
    }

    // Helper for compacted >512 disjoint activity runs under activity_only (intervening chat hidden)
    const runCompactedActivityOnlyCase = async (opts: {
      activitySeqs: number[];
      minRetainedSeq: number;
    }) => {
      let holdFirstBacklogPage = false;
      let backlogHeld = false;
      let releaseFirstBacklogPage!: () => void;
      const backlogPageHold = new Promise<void>((r) => {
        releaseFirstBacklogPage = r;
      });
      let currentRev = 1;
      const activitySet = new Set<number>(opts.activitySeqs);
      const serverMaxSeq = opts.activitySeqs[opts.activitySeqs.length - 1]!;

      const makeEv = (seq: number, kindOverride?: "activity" | "chat") => {
        const kind = kindOverride ?? (activitySet.has(seq) ? "activity" : "chat");
        if (kind === "chat") {
          return {
            id: `ev_cmp_${seq}`,
            seq,
            kind: "chat",
            ts: 100_000 + seq,
            payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: `Hidden chat ${seq}` },
            redactions: { count: 0, categories: [] },
          };
        }
        return {
          id: `ev_cmp_${seq}`,
          seq,
          kind: "activity",
          ts: 100_000 + seq,
          payload: { toolName: "bash", summary: `Activity ${seq}`, suppressedFields: [] },
          redactions: { count: 0, categories: [] },
        };
      };

      const allowedViews = ["activity_only"];
      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_only", includeRawStdout: false },
                disclosureRevision: currentRev,
                allowedGuestViews: allowedViews,
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const afterMatch = /afterSeq=(\d+)/.exec(url);
            const limitMatch = /limit=(\d+)/.exec(url);
            const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
            const limit = limitMatch ? Number(limitMatch[1]) : 500;
            if (currentRev === 1) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: afterSeq < 1 ? [makeEv(1, "activity")] : [],
                  nextCursor: 1,
                  disclosureLevel: "activity_only",
                  disclosure: { level: "activity_only", includeRawStdout: false },
                  disclosureRevision: 1,
                  allowedGuestViews: allowedViews,
                }),
              };
            }
            if (holdFirstBacklogPage && !backlogHeld && afterSeq === 0) {
              backlogHeld = true;
              await backlogPageHold;
            }
            const start = Math.max(afterSeq + 1, opts.minRetainedSeq);
            const events = [];
            let lastCursor = afterSeq;
            for (let s = start; s <= serverMaxSeq && events.length < limit; s += 1) {
              if (!activitySet.has(s)) {
                lastCursor = s;
                continue;
              }
              events.push(makeEv(s, "activity"));
              lastCursor = s;
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events,
                nextCursor: lastCursor,
                hasMore: lastCursor < serverMaxSeq,
                disclosureLevel: "activity_only",
                disclosure: { level: "activity_only", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: allowedViews,
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_r8_compact", "tok_r8_compact");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 20));

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      currentRev = 2;
      holdFirstBacklogPage = true;
      emitSse("disclosure", {
        level: "activity_only",
        allowedGuestViews: allowedViews,
        disclosureRevision: 2,
      });
      await new Promise((r) => setTimeout(r, 15));
      expect(backlogHeld).toBe(true);

      for (let seq = 2; seq <= 1001; seq += 1) {
        emitSse("stream_event", makeEv(seq, "activity"));
      }
      for (const seq of opts.activitySeqs) {
        emitSse("stream_event", makeEv(seq, "activity"));
      }

      releaseFirstBacklogPage();
      for (let i = 0; i < 80 && h.api.getState().disclosureResyncPending; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      return h;
    };

    // Case 5B: Exact Astra scenario — 513 disjoint activity runs at 1002, 1012, 1022, ..., 6122 (intervening
    // chat hidden under activity_only), forcing compaction of [1002, 1012] (count=2). Backlog starts at 1012 ->
    // ONLY 1002 is missing; retained 1012 MUST NOT be counted as missing!
    {
      const activitySeqs: number[] = [];
      for (let i = 0; i < 513; i += 1) {
        activitySeqs.push(1002 + i * 10);
      }
      const h = await runCompactedActivityOnlyCase({
        activitySeqs,
        minRetainedSeq: 1012,
      });
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1002,
        toSeq: 1002,
        missingCount: 1,
        minLost: 1,
        maxLost: 1,
        reason: "resync_overflow_gap",
      });
      const gapBar = h.getEl("g-gap-notice");
      expect(gapBar.classList.contains("hidden")).toBe(false);
      expect(gapBar.getAttribute("data-gap-from")).toBe("1002");
      expect(gapBar.getAttribute("data-gap-to")).toBe("1002");
      expect(gapBar.getAttribute("data-gap-count")).toBe("1");
    }

    // Case 5C: Asymmetric gap with >650 disjoint runs (1002 missing, 1003..1011 hidden chat, 1012+ retained)
    {
      const activitySeqs: number[] = [1002, 1012];
      for (let i = 1; i <= 650; i += 1) {
        activitySeqs.push(1012 + i * 2);
      }
      const h = await runCompactedActivityOnlyCase({
        activitySeqs,
        minRetainedSeq: 1012,
      });
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1002,
        toSeq: 1002,
        missingCount: 1,
        minLost: 1,
        maxLost: 1,
        reason: "resync_overflow_gap",
      });
      expect(h.getEl("g-gap-notice").getAttribute("data-gap-count")).toBe("1");
    }

    // Case 5D: Tail boundary after 513 disjoint activity runs (512 missing 1002..2024, hidden chat 2025..2033,
    // retained 513th activity at 2034) -> EXACTLY 512 missing, NOT 513!
    {
      const activitySeqs: number[] = [];
      for (let i = 0; i < 512; i += 1) {
        activitySeqs.push(1002 + i * 2);
      }
      activitySeqs.push(2034);
      const h = await runCompactedActivityOnlyCase({
        activitySeqs,
        minRetainedSeq: 2034,
      });
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1002,
        toSeq: 2024,
        missingCount: 512,
        minLost: 512,
        maxLost: 512,
        reason: "resync_overflow_gap",
      });
      expect(h.getEl("g-gap-notice").getAttribute("data-gap-count")).toBe("512");
    }

    // Case 5E: Multi-round compaction (>1,050 uniform gap-10 runs, forcing compacted ranges with count >= 4)
    {
      const activitySeqs: number[] = [];
      for (let i = 0; i < 1050; i += 1) {
        activitySeqs.push(1002 + i * 10);
      }
      const h1 = await runCompactedActivityOnlyCase({
        activitySeqs,
        minRetainedSeq: 1012,
      });
      expect(h1.api.getState().feedGapNotice).toEqual({
        fromSeq: 1002,
        toSeq: 1002,
        missingCount: 1,
        minLost: 1,
        maxLost: 1,
        reason: "resync_overflow_gap",
      });
      expect(h1.getEl("g-gap-notice").getAttribute("data-gap-count")).toBe("1");

      const h2 = await runCompactedActivityOnlyCase({
        activitySeqs,
        minRetainedSeq: 1032,
      });
      expect(h2.api.getState().feedGapNotice?.missingCount).toBe(3);
      expect(h2.api.getState().feedGapNotice?.fromSeq).toBe(1002);
      expect(h2.getEl("g-gap-notice").getAttribute("data-gap-count")).toBe("3");
    }
  });

  test("Astra R9-1: pollNonceBind bounds stalled headers and body reads with a deadline, recovers without overlapping requests, and ignores stale completions", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "peekfeed",
      tunnelAvailable: false,
    });

    // Case 1A: Headers resolve 200 OK, body json() stalls past deadline -> timeout aborts, schedules retry,
    // ignores late stale body resolution, and next poll matches cleanly without overlapping requests.
    {
      let bindPollCount = 0;
      let capturedPoll1Signal: AbortSignal | undefined;
      let resolveStalePoll1Body!: (v: unknown) => void;
      const stalePoll1Body = new Promise<unknown>((r) => {
        resolveStalePoll1Body = r;
      });
      let releasePoll2!: () => void;
      const poll2Hold = new Promise<void>((r) => {
        releasePoll2 = r;
      });

      const h = createPickerHarness({
        html,
        useFakeTimeouts: true,
        fetchImpl: async (url, init) => {
          if (url === "/api/launcher/active") return { ok: true, status: 200, json: async () => ({ active: false }) };
          if (url === "/api/launcher/consents") return { ok: true, status: 200, json: async () => ({ consents: [], suggestions: [] }) };
          if (url === "/api/launcher/sessions") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                ambiguous: true,
                snapshotId: "snap_stall_body",
                ambiguousPins: ["pin_a", "pin_b"],
                sessions: [
                  { id: "sess_a", pin: "pin_a", identityHash: "ident_a", agent: "claude", title: "Alpha", updatedAt: Date.now() - 1000, matchesWorkspace: true },
                  { id: "sess_b", pin: "pin_b", identityHash: "ident_b", agent: "codex", title: "Beta", updatedAt: Date.now() - 2000, matchesWorkspace: true },
                ],
              }),
            };
          }
          if (url === "/api/launcher/bind") {
            return { ok: true, status: 200, json: async () => ({ nonce: "pf-bind-stall", command: "echo pf-bind-stall" }) };
          }
          if (url === "/api/launcher/bind/pf-bind-stall") {
            bindPollCount += 1;
            if (bindPollCount === 1) {
              capturedPoll1Signal = init?.signal ?? undefined;
              return {
                ok: true,
                status: 200,
                json: () => stalePoll1Body,
              };
            }
            await poll2Hold;
            return {
              ok: true,
              status: 200,
              json: async () => ({ matched: true, status: "matched", pin: "pin_b", identityHash: "ident_b" }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      await new Promise((r) => setTimeout(r, 25));
      h.getEl("btn-nonce-bind").click();
      await new Promise((r) => setTimeout(r, 25));

      expect(h.api.getState().activeNonce).toBe("pf-bind-stall");
      const initialPollTimers = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 1500);
      expect(initialPollTimers).toHaveLength(1);

      // Start poll #1 -> headers arrive immediately, res.json() stalls
      const [pollTimer1Id, pollTimer1] = initialPollTimers[0]!;
      h.timeoutCallbacks.delete(pollTimer1Id);
      pollTimer1.fn();
      await new Promise((r) => setTimeout(r, 15));

      expect(bindPollCount).toBe(1);
      expect(capturedPoll1Signal).toBeDefined();
      expect(capturedPoll1Signal!.aborted).toBe(false);
      expect(h.api.getState().noncePollInFlightGen).toBe(h.api.getState().bindGeneration);
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 1500)).toHaveLength(0);
      const deadlineTimers1 = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 5000);
      expect(deadlineTimers1).toHaveLength(1);

      // Calling pollNonceBind() again while poll #1 body is stalled MUST NOT overlap requests
      await h.api.pollNonceBind();
      expect(bindPollCount).toBe(1);

      // Fire the 5000ms deadline timer -> aborts signal, clears in-flight state, schedules single 1500ms retry
      const [deadlineId1, deadline1] = deadlineTimers1[0]!;
      h.timeoutCallbacks.delete(deadlineId1);
      deadline1.fn();
      await new Promise((r) => setTimeout(r, 15));

      expect(capturedPoll1Signal!.aborted).toBe(true);
      expect(h.api.getState().noncePollInFlightGen).toBeNull();
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 5000)).toHaveLength(0);
      const retryTimers = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 1500);
      expect(retryTimers).toHaveLength(1);
      expect(h.getEl("nonce-wait-badge").classList.contains("hidden")).toBe(false);

      // Late resolution of the timed-out poll #1 body MUST be ignored (no stale match, no duplicate timer)
      resolveStalePoll1Body({ matched: true, status: "matched", pin: "pin_a", identityHash: "ident_a" });
      await new Promise((r) => setTimeout(r, 15));
      expect(h.api.getState().explicitlySelectedKey).toBe("");
      expect(h.api.getState().activeNonce).toBe("pf-bind-stall");
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 1500)).toHaveLength(1);

      // Fire the 1500ms retry timer -> starts poll #2; while in flight, no overlap allowed
      const [retryTimerId, retryTimer] = retryTimers[0]!;
      h.timeoutCallbacks.delete(retryTimerId);
      retryTimer.fn();
      await new Promise((r) => setTimeout(r, 15));

      expect(bindPollCount).toBe(2);
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 1500)).toHaveLength(0);
      await h.api.pollNonceBind();
      expect(bindPollCount).toBe(2);

      // Poll #2 succeeds -> adopts pin_b, clears nonce and all poll/deadline timers
      releasePoll2();
      await new Promise((r) => setTimeout(r, 20));
      expect(h.api.getState().explicitlySelectedKey).toBe("pin_b");
      expect(h.api.getState().pinnedSessionKey).toBe("pin_b");
      expect(h.api.getState().activeNonce).toBeNull();
      expect(h.api.getState().noncePollInFlightGen).toBeNull();
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 1500)).toHaveLength(0);
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 5000)).toHaveLength(0);
    }

    // Case 1B: Headers stall -> nonce/generation changes (new bind nonce or explicit selection) ->
    // aborts old request immediately, clears old deadline timer, and ignores stale completion without duplicating timers.
    {
      let bindIssueCount = 0;
      let capturedGen1Signal: AbortSignal | undefined;
      let resolveGen1Headers!: (res: { ok: boolean; status: number; json: () => Promise<unknown> }) => void;
      const gen1HeadersHold = new Promise<{ ok: boolean; status: number; json: () => Promise<unknown> }>((r) => {
        resolveGen1Headers = r;
      });

      const h = createPickerHarness({
        html,
        useFakeTimeouts: true,
        fetchImpl: async (url, init) => {
          if (url === "/api/launcher/active") return { ok: true, status: 200, json: async () => ({ active: false }) };
          if (url === "/api/launcher/consents") return { ok: true, status: 200, json: async () => ({ consents: [], suggestions: [] }) };
          if (url === "/api/launcher/sessions") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                ambiguous: true,
                snapshotId: "snap_stall_gen",
                ambiguousPins: ["pin_a", "pin_b"],
                sessions: [
                  { id: "sess_a", pin: "pin_a", identityHash: "ident_a", agent: "claude", title: "Alpha", updatedAt: Date.now() - 1000, matchesWorkspace: true },
                  { id: "sess_b", pin: "pin_b", identityHash: "ident_b", agent: "codex", title: "Beta", updatedAt: Date.now() - 2000, matchesWorkspace: true },
                ],
              }),
            };
          }
          if (url === "/api/launcher/bind") {
            bindIssueCount += 1;
            const n = `pf-bind-gen-${bindIssueCount}`;
            return { ok: true, status: 200, json: async () => ({ nonce: n, command: `echo ${n}` }) };
          }
          if (url === "/api/launcher/bind/pf-bind-gen-1") {
            capturedGen1Signal = init?.signal ?? undefined;
            return await gen1HeadersHold;
          }
          if (url === "/api/launcher/bind/pf-bind-gen-2") {
            return { ok: true, status: 200, json: async () => ({ matched: false, status: "pending" }) };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      await new Promise((r) => setTimeout(r, 25));
      h.getEl("btn-nonce-bind").click();
      await new Promise((r) => setTimeout(r, 25));
      expect(h.api.getState().activeNonce).toBe("pf-bind-gen-1");
      const gen1 = h.api.getState().bindGeneration;

      const t1 = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 1500);
      expect(t1).toHaveLength(1);
      h.timeoutCallbacks.delete(t1[0]![0]);
      t1[0]![1].fn();
      await new Promise((r) => setTimeout(r, 15));

      expect(capturedGen1Signal).toBeDefined();
      expect(capturedGen1Signal!.aborted).toBe(false);
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 5000)).toHaveLength(1);

      // Re-issue a new bind nonce while gen-1 headers are stalled
      h.getEl("btn-nonce-bind").click();
      await new Promise((r) => setTimeout(r, 25));

      expect(capturedGen1Signal!.aborted).toBe(true);
      expect(h.api.getState().activeNonce).toBe("pf-bind-gen-2");
      expect(h.api.getState().bindGeneration).toBeGreaterThan(gen1);
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 5000)).toHaveLength(0);
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 1500)).toHaveLength(1);

      // Stale gen-1 headers resolve late with a match -> MUST be ignored; gen-2 state and single timer intact
      resolveGen1Headers({
        ok: true,
        status: 200,
        json: async () => ({ matched: true, status: "matched", pin: "pin_b", identityHash: "ident_b" }),
      });
      await new Promise((r) => setTimeout(r, 20));
      expect(h.api.getState().activeNonce).toBe("pf-bind-gen-2");
      expect(h.api.getState().explicitlySelectedKey).toBe("");
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 1500)).toHaveLength(1);
      h.api.stopNoncePolling();
    }
  });

  test("Astra R9-2: fetchAuthorizedBacklog rejects malformed/empty 200 history pages instead of committing partial disclosure resync", async () => {
    const page1Events = Array.from({ length: 500 }, (_, i) => ({
      id: `p1_inv_${i + 1}`,
      seq: i + 1,
      kind: "activity",
      ts: 10_000 + i + 1,
      payload: { toolName: "bash", summary: `Page 1 step ${i + 1}`, suppressedFields: [] },
      redactions: { count: 0, categories: [] },
    }));
    const page2Events = [501, 502, 503, 504].map((seq) => ({
      id: `p2_inv_${seq}`,
      seq,
      kind: "activity",
      ts: 10_000 + seq,
      payload: { toolName: "bash", summary: `Page 2 step ${seq}`, suppressedFields: [] },
      redactions: { count: 0, categories: [] },
    }));

    const invalidPage2Payloads: Array<{ label: string; body: unknown }> = [
      { label: "empty object {}", body: {} },
      { label: "non-array events", body: { events: "not-an-array", nextCursor: 504, disclosureLevel: "activity_plus_chat" } },
      { label: "missing nextCursor", body: { events: [], disclosureLevel: "activity_plus_chat" } },
      { label: "null nextCursor", body: { events: [], nextCursor: null, disclosureLevel: "activity_plus_chat" } },
      { label: "string nextCursor", body: { events: [], nextCursor: "504", disclosureLevel: "activity_plus_chat" } },
      { label: "negative nextCursor", body: { events: [], nextCursor: -1, disclosureLevel: "activity_plus_chat" } },
      { label: "array root payload", body: [] },
      { label: "null root payload", body: null },
    ];

    for (const tc of invalidPage2Payloads) {
      let serveInvalidPage2 = true;
      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            if (url.includes("afterSeq=0")) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: page1Events,
                  nextCursor: 500,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                  disclosureRevision: 2,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            if (url.includes("afterSeq=500")) {
              if (serveInvalidPage2) {
                return {
                  ok: true,
                  status: 200,
                  json: async () => tc.body,
                };
              }
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: page2Events,
                  nextCursor: 504,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                  disclosureRevision: 2,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: [],
                nextCursor: 504,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_inv_page", "tok_inv_page");
      h.api.setDisclosureLevel("activity_plus_chat");
      h.scheduledTimeouts.length = 0;

      // Direct fetchAuthorizedBacklog in snapshot mode MUST reject malformed page 2 as failed, not reachedEnd
      const snapRes = await h.api.fetchAuthorizedBacklog(h.api.getState().syncEpoch, {
        rebuildSnapshot: true,
        replaceSameSeq: true,
      });
      expect(snapRes.complete, tc.label).toBe(false);
      expect(snapRes.failed, tc.label).toBe(true);
      expect(snapRes.aborted, tc.label).toBe(false);
      expect(h.api.getState().received.length, tc.label).toBe(0);

      // Direct fetchAuthorizedBacklog in non-snapshot mode MUST also reject as failed/aborted
      const initRes = await h.api.fetchAuthorizedBacklog(h.api.getState().syncEpoch);
      expect(initRes.complete, tc.label).toBe(false);
      expect(initRes.failed, tc.label).toBe(true);
      expect(initRes.aborted, tc.label).toBe(true);

      // End-to-end resyncAfterDisclosureChange MUST NOT commit partial page 1 and MUST schedule retry
      h.scheduledTimeouts.length = 0;
      await h.api.resyncAfterDisclosureChange();
      expect(h.api.getState().received.length, tc.label).toBe(0);
      expect(h.api.getState().disclosureResyncPending, tc.label).toBe(true);
      const retryTimer = h.scheduledTimeouts.find((t) => !t.cleared && t.ms === 300);
      expect(retryTimer, tc.label).toBeDefined();

      // Once page 2 recovers with valid server shape, retry commits the full 504-event snapshot
      serveInvalidPage2 = false;
      retryTimer!.fn();
      await new Promise((r) => setTimeout(r, 30));
      expect(h.api.getState().disclosureResyncPending, tc.label).toBe(false);
      expect(h.api.getState().received.length, tc.label).toBe(504);
      expect(h.api.getState().received.some((e) => e.id === "p2_inv_504"), tc.label).toBe(true);
    }
  });

  test("Astra R10-1: timed-out matched bind poll retries against real launcher without 404, while expiring at expiresAt and failing closed on consent/identity change", async () => {
    tmpRoot = mkdtempSync(join(tmpdir(), "peekfeed-bind-retry-"));
    const workspaceDir = join(tmpRoot, "repo");
    mkdirSync(workspaceDir, { recursive: true, mode: 0o755 });
    mkdirSync(join(workspaceDir, ".git"), { recursive: true, mode: 0o755 });
    writeFileSync(join(workspaceDir, "README.md"), "# synthetic bind retry fixture\n");

    const writeJsonl = (filePath: string, updatedAt: number, ...records: unknown[]) => {
      mkdirSync(dirname(filePath), { recursive: true });
      writeFileSync(filePath, records.map((r) => JSON.stringify(r) + "\n").join(""));
      utimesSync(filePath, updatedAt / 1000, updatedAt / 1000);
      return filePath;
    };
    const claudeRec = (uuid: string, text: string) => ({
      type: "assistant",
      uuid,
      cwd: workspaceDir,
      timestamp: Date.now(),
      message: { content: text },
    });
    const appendClaudeBindExec = (filePath: string, nonce: string, command: string, callId: string) => {
      appendFileSync(
        filePath,
        JSON.stringify({
          type: "assistant",
          uuid: `exec-${callId}`,
          cwd: workspaceDir,
          timestamp: Date.now(),
          message: { content: [{ type: "tool_use", id: callId, name: "Bash", input: { command } }] },
        }) +
          "\n" +
          JSON.stringify({
            type: "user",
            uuid: `res-${callId}`,
            cwd: workspaceDir,
            timestamp: Date.now(),
            message: { content: [{ type: "tool_result", tool_use_id: callId, content: `${nonce}\n` }] },
          }) +
          "\n",
      );
    };

    // Part A: Real PeekfeedLauncherServer + real picker pollNonceBind() E2E:
    // Poll #1 matches on the server, then its response body stalls past the 5s client deadline;
    // Poll #2 retries the same nonce against the live launcher and retrieves the cached match (not 404).
    const claudeDir = join(tmpRoot, "claude-projects");
    const now = Date.now();
    const s1 = writeJsonl(join(claudeDir, "proj", "bind-1.jsonl"), now, claudeRec("b1", "Session One"));
    const s2 = writeJsonl(join(claudeDir, "proj", "bind-2.jsonl"), now - 5_000, claudeRec("b2", "Session Two"));

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      renderHtml: renderLauncherPickerHtml,
      disableControlFile: true,
      consentConfigDir: join(tmpRoot, "consents-a"),
      discoverOptions: {
        claudeProjectsDir: claudeDir,
        codexSessionsDir: join(tmpRoot, "empty-codex"),
        includeDefaultAgentDirs: false,
      },
    });
    activeLauncher = launcher;
    const addr = await launcher.start();
    const html = await (await fetch(`${addr.localUrl}/`)).text();

    let bindPollAttempts = 0;
    let poll1Status = 0;
    let poll2Status = 0;
    let poll1Signal: AbortSignal | undefined;
    let resolveStalledPoll1Body!: (data: unknown) => void;
    const stalledPoll1Body = new Promise<unknown>((r) => {
      resolveStalledPoll1Body = r;
    });
    let bearerHeader = "";
    let issuedNonce = "";
    let issuedCommand = "";

    const h = createPickerHarness({
      html,
      hash: `#bootstrap=${encodeURIComponent(addr.bootstrapToken)}`,
      useFakeTimeouts: true,
      fetchImpl: async (url, init) => {
        const hdrs: Record<string, string> = {
          Origin: addr.localUrl,
          "Sec-Fetch-Site": "same-origin",
          ...((init?.headers as Record<string, string>) ?? {}),
        };
        if (hdrs.Authorization) bearerHeader = hdrs.Authorization;
        const res = await fetch(`${addr.localUrl}${url}`, {
          method: init?.method ?? "GET",
          headers: hdrs,
          body: init?.body,
        });
        const realBody = await res.json();
        if (url === "/api/launcher/bind" && res.ok) {
          issuedNonce = String((realBody as { nonce: string }).nonce);
          issuedCommand = String((realBody as { command: string }).command);
        }
        if (url.startsWith("/api/launcher/bind/")) {
          bindPollAttempts += 1;
          if (bindPollAttempts === 1) {
            poll1Status = res.status;
            poll1Signal = init?.signal ?? undefined;
            return {
              ok: res.ok,
              status: res.status,
              json: () => stalledPoll1Body,
            };
          }
          poll2Status = res.status;
        }
        return {
          ok: res.ok,
          status: res.status,
          json: async () => realBody,
        };
      },
    });

    await new Promise((r) => setTimeout(r, 80));
    expect(h.api.getState().authState).toBe("ready");

    h.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 50));
    expect(issuedNonce).toMatch(/^pf-bind-/);
    expect(h.api.getState().activeNonce).toBe(issuedNonce);

    // Execute the bind command in session 1 BEFORE poll #1 so poll #1 matches on the server
    appendClaudeBindExec(s1, issuedNonce, issuedCommand, "call-stall-1");

    const poll1Timers = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 1500);
    expect(poll1Timers).toHaveLength(1);
    h.timeoutCallbacks.delete(poll1Timers[0]![0]);
    poll1Timers[0]![1].fn();
    await new Promise((r) => setTimeout(r, 40));

    // Server matched on poll #1 (200), but client res.json() is stalled waiting on deadline timer
    expect(bindPollAttempts).toBe(1);
    expect(poll1Status).toBe(200);
    expect(poll1Signal?.aborted).toBe(false);
    const deadlineTimers = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 5000);
    expect(deadlineTimers).toHaveLength(1);

    // Fire the 5000ms deadline timer -> aborts poll #1 and schedules 1500ms retry
    h.timeoutCallbacks.delete(deadlineTimers[0]![0]);
    deadlineTimers[0]![1].fn();
    await new Promise((r) => setTimeout(r, 30));
    expect(poll1Signal?.aborted).toBe(true);
    expect(h.api.getState().activeNonce).toBe(issuedNonce);

    // Even if >64KB of transcript output is appended after poll #1 (pushing echo <nonce> past the
    // 64KB tail scan window), the cached match MUST still be retrievable while identity is intact.
    appendFileSync(s1, JSON.stringify(claudeRec("pad-after-match", "x".repeat(70 * 1024))) + "\n");

    const retryTimers = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 1500);
    expect(retryTimers).toHaveLength(1);
    h.timeoutCallbacks.delete(retryTimers[0]![0]);
    retryTimers[0]![1].fn();
    await new Promise((r) => setTimeout(r, 50));

    // Retry retrieves the cached match (200) instead of 404 and selects session 1!
    expect(bindPollAttempts).toBe(2);
    expect(poll2Status).toBe(200);
    expect(h.api.getState().activeNonce).toBeNull();
    expect(h.api.getState().explicitlySelectedKey).toBeTruthy();
    expect(h.getEl("nonce-status-text").textContent).toContain("対象セッションを特定しました");
    resolveStalledPoll1Body({ matched: true, status: "matched" });

    // Part B: File identity change (inode swap) after cached match MUST fail closed with 409 (and evict nonce).
    const getHeaders = {
      Origin: addr.localUrl,
      "Sec-Fetch-Site": "same-origin",
      Authorization: bearerHeader,
    };
    const postHeaders = {
      ...getHeaders,
      "Content-Type": "application/json",
    };
    const swapBindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({}),
    });
    expect(swapBindRes.status).toBe(200);
    const swapBind = (await swapBindRes.json()) as { nonce: string; command: string };
    appendClaudeBindExec(s1, swapBind.nonce, swapBind.command, "call-inode-swap");

    const swapMatch1 = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(swapBind.nonce)}`, {
      headers: getHeaders,
    });
    expect(swapMatch1.status).toBe(200);
    expect((await swapMatch1.json()) as { matched: boolean }).toMatchObject({ matched: true });

    // Replace s1 with a different inode via atomic rename
    const s1Replacement = join(claudeDir, "proj", "bind-1-replacement.jsonl");
    writeFileSync(s1Replacement, JSON.stringify(claudeRec("swapped", "Replaced file")) + "\n");
    renameSync(s1Replacement, s1);

    const swapMatch2 = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(swapBind.nonce)}`, {
      headers: getHeaders,
    });
    expect(swapMatch2.status).toBe(409);
    expect(await swapMatch2.json()).toMatchObject({ error: "incomplete_bind_scan" });
    const swapMatch3 = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(swapBind.nonce)}`, {
      headers: getHeaders,
    });
    expect(swapMatch3.status).toBe(404);

    // Part C: Consent revocation after cached match MUST fail closed (409 on disk revoke / 404 on API revoke).
    await launcher.close();
    activeLauncher = undefined;

    const agDir = join(tmpRoot, "ag-brain");
    const ag1 = writeJsonl(
      join(agDir, "conv-a", ".system_generated", "logs", "transcript.jsonl"),
      Date.now(),
      { type: "USER_INPUT", content: "Inspect README" },
      { type: "PLANNER_RESPONSE", content: "Reading", tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "README.md") } }] },
    );
    writeJsonl(
      join(agDir, "conv-b", ".system_generated", "logs", "transcript.jsonl"),
      Date.now() - 4_000,
      { type: "USER_INPUT", content: "Inspect README 2" },
      { type: "PLANNER_RESPONSE", content: "Reading", tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "README.md") } }] },
    );

    const consentStore = new DirectoryConsentStore({ configDir: join(tmpRoot, "consents-c") });
    const grant = consentStore.grant("antigravity", agDir);
    const agLauncher = new PeekfeedLauncherServer({
      workspaceDir,
      renderHtml: renderLauncherPickerHtml,
      disableControlFile: true,
      consentStore,
      bindTtlMs: 140,
      discoverOptions: {
        claudeProjectsDir: join(tmpRoot, "empty-claude-c"),
        codexSessionsDir: join(tmpRoot, "empty-codex-c"),
        includeDefaultAgentDirs: false,
      },
    });
    activeLauncher = agLauncher;
    const agAddr = await agLauncher.start();
    const agBoot = (await (
      await fetch(`${agAddr.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: agAddr.localUrl,
          "Sec-Fetch-Site": "same-origin",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ bootstrap: agAddr.bootstrapToken }),
      })
    ).json()) as { sessionBearer: string };
    const agGetHeaders = {
      Origin: agAddr.localUrl,
      "Sec-Fetch-Site": "same-origin",
      Authorization: `Bearer ${agBoot.sessionBearer}`,
    };
    const agPostHeaders = { ...agGetHeaders, "Content-Type": "application/json" };

    const agSessions = (await (
      await fetch(`${agAddr.localUrl}/api/launcher/sessions`, { headers: agGetHeaders })
    ).json()) as { ambiguous: boolean; ambiguousPins: string[] };
    expect(agSessions.ambiguous).toBe(true);
    expect(agSessions.ambiguousPins).toHaveLength(2);

    const appendAgBindExec = (filePath: string, nonce: string, command: string, callId: string) => {
      appendFileSync(
        filePath,
        JSON.stringify({
          type: "PLANNER_RESPONSE",
          content: "Running bind",
          tool_calls: [{ id: callId, name: "run_command", args: { CommandLine: command } }],
        }) +
          "\n" +
          JSON.stringify({
            type: "TOOL_RESPONSE",
            tool_call_id: callId,
            name: "run_command",
            exitCode: 0,
            output: `${nonce}\n`,
          }) +
          "\n",
      );
    };

    // Part C1: Cached match expires strictly after original expiresAt (returns 410 then 404).
    const expBind = (await (
      await fetch(`${agAddr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: agPostHeaders,
        body: JSON.stringify({}),
      })
    ).json()) as { nonce: string; command: string; expiresAt: number };
    appendAgBindExec(ag1, expBind.nonce, expBind.command, "ag-exp-1");
    const expPoll1 = await fetch(`${agAddr.localUrl}/api/launcher/bind/${encodeURIComponent(expBind.nonce)}`, {
      headers: agGetHeaders,
    });
    expect(expPoll1.status).toBe(200);
    expect(await expPoll1.json()).toMatchObject({ matched: true, status: "matched" });

    // Immediate retry before expiresAt retrieves cached match
    const expPoll2 = await fetch(`${agAddr.localUrl}/api/launcher/bind/${encodeURIComponent(expBind.nonce)}`, {
      headers: agGetHeaders,
    });
    expect(expPoll2.status).toBe(200);
    expect(await expPoll2.json()).toMatchObject({ matched: true, status: "matched" });

    // Wait past expiresAt -> MUST expire with 410 and delete the cached entry
    await Bun.sleep(170);
    const expPoll3 = await fetch(`${agAddr.localUrl}/api/launcher/bind/${encodeURIComponent(expBind.nonce)}`, {
      headers: agGetHeaders,
    });
    expect(expPoll3.status).toBe(410);
    const expPoll4 = await fetch(`${agAddr.localUrl}/api/launcher/bind/${encodeURIComponent(expBind.nonce)}`, {
      headers: agGetHeaders,
    });
    expect(expPoll4.status).toBe(404);

    // Part C2: External consent revocation on cached match MUST fail closed with 409 consent_revoked.
    const revBind = (await (
      await fetch(`${agAddr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: agPostHeaders,
        body: JSON.stringify({}),
      })
    ).json()) as { nonce: string; command: string };
    appendAgBindExec(ag1, revBind.nonce, revBind.command, "ag-rev-1");
    const revPoll1 = await fetch(`${agAddr.localUrl}/api/launcher/bind/${encodeURIComponent(revBind.nonce)}`, {
      headers: agGetHeaders,
    });
    expect(revPoll1.status).toBe(200);
    expect(await revPoll1.json()).toMatchObject({ matched: true, status: "matched" });

    // Revoke directly in consentStore (simulating disk/external revocation) before retry
    consentStore.revoke(grant.id);
    const revPoll2 = await fetch(`${agAddr.localUrl}/api/launcher/bind/${encodeURIComponent(revBind.nonce)}`, {
      headers: agGetHeaders,
    });
    expect(revPoll2.status).toBe(409);
    expect(await revPoll2.json()).toMatchObject({ error: "consent_revoked" });
  });

  test("Astra R10-2: fetchAuthorizedBacklog rejects nonempty non-advancing or backwards-cursor history pages without committing partial disclosure resync, while empty terminal page completes normally", async () => {
    const page1Events = Array.from({ length: 500 }, (_, i) => ({
      id: `p1_rep_${i + 1}`,
      seq: i + 1,
      kind: "activity",
      ts: 20_000 + i + 1,
      payload: { toolName: "bash", summary: `Page 1 step ${i + 1}`, suppressedFields: [] },
      redactions: { count: 0, categories: [] },
    }));
    const page2Events = [501, 502, 503, 504].map((seq) => ({
      id: `p2_rep_${seq}`,
      seq,
      kind: "activity",
      ts: 20_000 + seq,
      payload: { toolName: "bash", summary: `Page 2 step ${seq}`, suppressedFields: [] },
      redactions: { count: 0, categories: [] },
    }));

    const invalidCursorPage2Cases: Array<{ label: string; body: Record<string, unknown> }> = [
      {
        label: "repeated nonempty page 1 with nextCursor === prevCursor (500)",
        body: {
          events: page1Events,
          nextCursor: 500,
          disclosureLevel: "activity_plus_chat",
          disclosure: { level: "activity_plus_chat", includeRawStdout: false },
          disclosureRevision: 2,
          allowedGuestViews: ["all", "chat_only", "activity_only"],
        },
      },
      {
        label: "repeated nonempty page 1 with nextCursor === 500 and hasMore: false",
        body: {
          events: page1Events,
          nextCursor: 500,
          hasMore: false,
          disclosureLevel: "activity_plus_chat",
          disclosure: { level: "activity_plus_chat", includeRawStdout: false },
          disclosureRevision: 2,
          allowedGuestViews: ["all", "chat_only", "activity_only"],
        },
      },
      {
        label: "nonempty page with backwards nextCursor < prevCursor (499)",
        body: {
          events: page1Events.slice(0, 10),
          nextCursor: 499,
          disclosureLevel: "activity_plus_chat",
          disclosure: { level: "activity_plus_chat", includeRawStdout: false },
          disclosureRevision: 2,
          allowedGuestViews: ["all", "chat_only", "activity_only"],
        },
      },
      {
        label: "empty page with backwards nextCursor < prevCursor (499)",
        body: {
          events: [],
          nextCursor: 499,
          disclosureLevel: "activity_plus_chat",
          disclosure: { level: "activity_plus_chat", includeRawStdout: false },
          disclosureRevision: 2,
          allowedGuestViews: ["all", "chat_only", "activity_only"],
        },
      },
    ];

    for (const tc of invalidCursorPage2Cases) {
      let serveInvalidPage2 = true;
      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            if (url.includes("afterSeq=0")) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: page1Events,
                  nextCursor: 500,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                  disclosureRevision: 2,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            if (url.includes("afterSeq=500")) {
              if (serveInvalidPage2) {
                return { ok: true, status: 200, json: async () => tc.body };
              }
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: page2Events,
                  nextCursor: 504,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                  disclosureRevision: 2,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: [],
                nextCursor: 504,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_rep_page", "tok_rep_page");
      h.api.setDisclosureLevel("activity_plus_chat");
      h.scheduledTimeouts.length = 0;

      // Snapshot mode MUST reject the non-advancing/backwards page via invalidPage without committing partial events
      const snapRes = await h.api.fetchAuthorizedBacklog(h.api.getState().syncEpoch, {
        rebuildSnapshot: true,
        replaceSameSeq: true,
      });
      expect(snapRes.complete, tc.label).toBe(false);
      expect(snapRes.failed, tc.label).toBe(true);
      expect(snapRes.invalidPage, tc.label).toBe(true);
      expect(snapRes.aborted, tc.label).toBe(false);
      expect(h.api.getState().received.length, tc.label).toBe(0);

      // Non-snapshot mode MUST also reject as failed/invalidPage/aborted
      const initRes = await h.api.fetchAuthorizedBacklog(h.api.getState().syncEpoch);
      expect(initRes.complete, tc.label).toBe(false);
      expect(initRes.failed, tc.label).toBe(true);
      expect(initRes.invalidPage, tc.label).toBe(true);
      expect(initRes.aborted, tc.label).toBe(true);

      // End-to-end resyncAfterDisclosureChange MUST NOT commit partial 1..500 snapshot and MUST schedule retry
      h.api.getState().received.length = 0;
      h.scheduledTimeouts.length = 0;
      await h.api.resyncAfterDisclosureChange();
      expect(h.api.getState().received.length, tc.label).toBe(0);
      expect(h.api.getState().disclosureResyncPending, tc.label).toBe(true);
      const retryTimer = h.scheduledTimeouts.find((t) => !t.cleared && t.ms === 300);
      expect(retryTimer, tc.label).toBeDefined();

      // Once page 2 returns advancing events 501..504 followed by empty terminal page, retry commits full 504-event snapshot
      serveInvalidPage2 = false;
      retryTimer!.fn();
      await new Promise((r) => setTimeout(r, 30));
      expect(h.api.getState().disclosureResyncPending, tc.label).toBe(false);
      expect(h.api.getState().received.length, tc.label).toBe(504);
      expect(h.api.getState().received.some((e) => e.id === "p2_rep_504"), tc.label).toBe(true);
    }

    // Valid empty terminal page { events: [], nextCursor: 500 } MUST still complete normally!
    const hEmpty = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 2,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          if (url.includes("afterSeq=0")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: page1Events,
                nextCursor: 500,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: [],
              nextCursor: 500,
              disclosureLevel: "activity_plus_chat",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 2,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
            }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });
    hEmpty.api.setGuestAuth("g_term_page", "tok_term_page");
    hEmpty.api.setDisclosureLevel("activity_plus_chat");
    const termSnap = await hEmpty.api.fetchAuthorizedBacklog(hEmpty.api.getState().syncEpoch, {
      rebuildSnapshot: true,
      replaceSameSeq: true,
    });
    expect(termSnap.complete).toBe(true);
    expect(termSnap.failed).toBeUndefined();
    expect(termSnap.invalidPage).toBeUndefined();
    expect(hEmpty.api.getState().received.length).toBe(500);
    expect(hEmpty.api.getState().received[499]?.id).toBe("p1_rep_500");
  });

  test("Astra R11-1: stalled picker read (hanging body or hanging headers) never starves bearer refresh and recovers cleanly after read timeout", async () => {
    const html = renderLauncherPickerHtml({
      bootstrapMode: true,
      workspaceName: "stalled-picker-read-ws",
      tunnelAvailable: false,
    });

    for (const stallMode of ["hanging_body", "hanging_headers"] as const) {
      let currentValidBearer = "bearer_r11_v1";
      let refreshCount = 0;
      let sessionsCalls = 0;
      let stallNextSessions = false;
      let capturedStalledSignal: AbortSignal | undefined;
      let resolveLateBody: ((val: unknown) => void) | null = null;
      let resolveLateHeaders: ((val: unknown) => void) | null = null;

      const h = createPickerHarness({
        html,
        hash: "#bootstrap=boot_r11_1",
        useFakeTimeouts: true,
        fetchImpl: async (url, init) => {
          const authHeader = (init?.headers as Record<string, string> | undefined)?.["Authorization"] ?? "";
          if (url === "/api/launcher/bootstrap") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                sessionBearer: currentValidBearer,
                expiresAt: Date.now() + 30_000, // Within 120s refresh window
              }),
            };
          }
          if (authHeader !== `Bearer ${currentValidBearer}`) {
            return { ok: false, status: 401, json: async () => ({ error: "Unauthorized" }) };
          }
          if (url === "/api/launcher/refresh") {
            refreshCount += 1;
            currentValidBearer = `bearer_r11_v${refreshCount + 1}`;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                sessionBearer: currentValidBearer,
                expiresAt: Date.now() + 30_000, // Keep eligible for subsequent tick renewal
              }),
            };
          }
          if (url === "/api/launcher/active") {
            return { ok: true, status: 200, json: async () => ({ active: false }) };
          }
          if (url === "/api/launcher/consents") {
            return { ok: true, status: 200, json: async () => ({ consents: [] }) };
          }
          if (url === "/api/launcher/sessions") {
            sessionsCalls += 1;
            if (stallNextSessions) {
              stallNextSessions = false;
              capturedStalledSignal = init?.signal ?? undefined;
              if (stallMode === "hanging_headers") {
                return (await new Promise((resolve) => {
                  resolveLateHeaders = resolve;
                })) as { ok: boolean; status: number; json: () => Promise<unknown> };
              }
              return {
                ok: true,
                status: 200,
                json: () =>
                  new Promise((resolve) => {
                    resolveLateBody = resolve;
                  }),
              };
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                sessions: [
                  {
                    id: `sess_recovered_${sessionsCalls}`,
                    pin: `pin_recovered_${sessionsCalls}`,
                    identityHash: `id_hash_${sessionsCalls}`,
                    agent: "claude",
                    title: `Recovered Session ${sessionsCalls}`,
                    matchesWorkspace: true,
                    updatedAt: Date.now(),
                  },
                ],
                ambiguous: false,
                ambiguousPins: [],
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      // Wait for initial bootstrap + initial refreshAll() to finish
      for (let i = 0; i < 20 && sessionsCalls < 1; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(h.api.getState().authState, stallMode).toBe("ready");
      expect(h.api.getState().sessionBearer, stallMode).toBe("bearer_r11_v1");
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 8000), stallMode).toHaveLength(0);

      const tick = h.intervalCallbacks.find((c) => c.ms === 10000);
      expect(tick, stallMode).toBeDefined();

      // Tick 1: refreshes bearer_r11_v1 -> bearer_r11_v2, then starts refreshAll() whose /sessions stalls
      stallNextSessions = true;
      tick!.fn();
      for (let i = 0; i < 20 && sessionsCalls < 2; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(refreshCount, stallMode).toBe(1);
      expect(h.api.getState().sessionBearer, stallMode).toBe("bearer_r11_v2");
      expect(capturedStalledSignal, stallMode).toBeDefined();
      expect(capturedStalledSignal!.aborted, stallMode).toBe(false);
      const stalledReadTimers = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 8000);
      expect(stalledReadTimers, stallMode).toHaveLength(1);

      // Tick 2 fires WHILE Tick 1's /sessions read is STILL stalled:
      // Bearer MUST STILL renew (bearer_r11_v2 -> bearer_r11_v3) without starting a duplicate refreshAll()!
      tick!.fn();
      for (let i = 0; i < 20 && h.api.getState().sessionBearer !== "bearer_r11_v3"; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(refreshCount, stallMode).toBe(2);
      expect(h.api.getState().authState, stallMode).toBe("ready");
      expect(h.api.getState().sessionBearer, stallMode).toBe("bearer_r11_v3");
      expect(sessionsCalls, stallMode).toBe(2);

      // Now fire the 8000ms read deadline timer -> aborts the stalled read and unblocks future refreshAll() ticks
      const [timerId, timerEntry] = stalledReadTimers[0]!;
      h.timeoutCallbacks.delete(timerId);
      timerEntry.fn();
      await new Promise((r) => setTimeout(r, 20));

      expect(capturedStalledSignal!.aborted, stallMode).toBe(true);
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 8000), stallMode).toHaveLength(0);
      expect(h.api.getState().authState, stallMode).toBe("ready");

      // Late completion (including a late 401 on the already-aborted read) MUST NOT trigger reauth or unhandled errors
      if (resolveLateBody) {
        resolveLateBody({ sessions: [] });
      }
      if (resolveLateHeaders) {
        resolveLateHeaders({ ok: false, status: 401, json: async () => ({ error: "late_401" }) });
      }
      await new Promise((r) => setTimeout(r, 15));
      expect(h.api.getState().authState, stallMode).toBe("ready");
      expect(h.api.getState().sessionBearer, stallMode).toBe("bearer_r11_v3");

      // Tick 3: bearer renews again AND refreshAll() recovers cleanly with the new bearer
      tick!.fn();
      for (let i = 0; i < 20 && (sessionsCalls < 3 || h.api.getState().sessionBearer !== "bearer_r11_v4"); i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      await new Promise((r) => setTimeout(r, 15));
      expect(refreshCount, stallMode).toBe(3);
      expect(h.api.getState().sessionBearer, stallMode).toBe("bearer_r11_v4");
      expect(sessionsCalls, stallMode).toBe(3);
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 8000), stallMode).toHaveLength(0);
    }
  });

  test("Astra R11-2: pollIncrementalEvents and fetchAuthorizedBacklog reject malformed or inconsistent event pages without advancing maxSeenSeq and recover on retry", async () => {
    const makeEv = (seq: number) => ({
      id: `r11_ev_${seq}`,
      seq,
      kind: "activity",
      ts: 30_000 + seq,
      payload: { toolName: "bash", summary: `Step ${seq}`, suppressedFields: [] },
      redactions: { count: 0, categories: [] },
    });
    const page1Events = Array.from({ length: 500 }, (_, i) => makeEv(i + 1));
    const page2Events = [501, 502, 503, 504].map((seq) => makeEv(seq));

    const malformedPollPages: Array<{ label: string; body: unknown }> = [
      { label: "missing events with advancing nextCursor (exact Astra repro)", body: { nextCursor: 504 } },
      { label: "non-array events with advancing nextCursor", body: { events: "corrupt", nextCursor: 504 } },
      { label: "empty events jumping nextCursor forward", body: { events: [], nextCursor: 504 } },
      { label: "empty events moving nextCursor backwards", body: { events: [], nextCursor: 499 } },
      { label: "nonempty page repeating requested cursor", body: { events: [makeEv(500)], nextCursor: 500 } },
      { label: "nonempty page with nextCursor ahead of last event seq", body: { events: [makeEv(501)], nextCursor: 504 } },
      { label: "nonempty page with nextCursor behind last event seq", body: { events: [makeEv(501), makeEv(502)], nextCursor: 501 } },
      { label: "nonempty page with non-monotonic event seqs", body: { events: [makeEv(502), makeEv(501)], nextCursor: 501 } },
      { label: "nonempty page with null event element", body: { events: [null], nextCursor: 501 } },
      { label: "nonempty page missing nextCursor", body: { events: [makeEv(501)] } },
    ];

    // Part A: pollIncrementalEvents() rejects every malformed/inconsistent page without advancing maxSeenSeq or re-arming 50ms loop,
    // then recovers events 501..504 on the next poll from afterSeq=500.
    for (const tc of malformedPollPages) {
      let serveMalformed = true;
      const requestedAfterSeqs: number[] = [];

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const m = /afterSeq=(\d+)/.exec(url);
            const afterSeq = m ? Number(m[1]) : 0;
            requestedAfterSeqs.push(afterSeq);
            if (afterSeq === 0) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: page1Events,
                  nextCursor: 500,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                  disclosureRevision: 1,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            if (afterSeq === 500 && !url.includes("waitMs=")) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: [],
                  nextCursor: 500,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                  disclosureRevision: 1,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            if (serveMalformed) {
              return { ok: true, status: 200, json: async () => tc.body };
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: page2Events,
                nextCursor: 504,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_r11_poll", "tok_r11_poll");
      h.api.setDisclosureLevel("activity_plus_chat");
      const initRes = await h.api.fetchAuthorizedBacklog(h.api.getState().syncEpoch);
      expect(initRes.complete, tc.label).toBe(true);
      expect(h.api.getState().maxSeenSeq, tc.label).toBe(500);
      expect(h.api.getState().received.length, tc.label).toBe(500);

      h.api.setSseErrored(true);
      requestedAfterSeqs.length = 0;
      h.scheduledTimeouts.length = 0;

      // Poll #1 receives malformed page -> MUST NOT advance maxSeenSeq, MUST NOT apply partial rows, MUST NOT 50ms-rearm
      await h.api.pollIncrementalEvents({ waitMs: 20000 });
      expect(requestedAfterSeqs, tc.label).toEqual([500]);
      expect(h.api.getState().maxSeenSeq, tc.label).toBe(500);
      expect(h.api.getState().received.length, tc.label).toBe(500);
      expect(h.scheduledTimeouts.filter((t) => t.ms === 50).length, tc.label).toBe(0);

      // Poll #2 from prior cursor 500 recovers events 501..504 cleanly and advances maxSeenSeq to 504
      serveMalformed = false;
      await h.api.pollIncrementalEvents({ waitMs: 20000 });
      expect(requestedAfterSeqs, tc.label).toEqual([500, 500]);
      expect(h.api.getState().maxSeenSeq, tc.label).toBe(504);
      expect(h.api.getState().received.length, tc.label).toBe(504);
      expect(h.api.getState().received.slice(-4).map((e) => e.seq), tc.label).toEqual([501, 502, 503, 504]);
      expect(h.scheduledTimeouts.filter((t) => t.ms === 50).length, tc.label).toBe(1);
    }

    // Part B: fetchAuthorizedBacklog() also rejects nextCursor mismatch with last event seq, empty forward jump, and non-monotonic seqs
    const inconsistentBacklogPages: Array<{ label: string; body: Record<string, unknown> }> = [
      {
        label: "nonempty page with nextCursor ahead of last event seq (501 vs 504)",
        body: {
          events: [makeEv(501)],
          nextCursor: 504,
          disclosureLevel: "activity_plus_chat",
          disclosure: { level: "activity_plus_chat", includeRawStdout: false },
          disclosureRevision: 2,
          allowedGuestViews: ["all", "chat_only", "activity_only"],
        },
      },
      {
        label: "empty page jumping nextCursor forward from 500 to 504",
        body: {
          events: [],
          nextCursor: 504,
          disclosureLevel: "activity_plus_chat",
          disclosure: { level: "activity_plus_chat", includeRawStdout: false },
          disclosureRevision: 2,
          allowedGuestViews: ["all", "chat_only", "activity_only"],
        },
      },
      {
        label: "nonempty page with non-monotonic event seqs",
        body: {
          events: [makeEv(503), makeEv(502)],
          nextCursor: 502,
          disclosureLevel: "activity_plus_chat",
          disclosure: { level: "activity_plus_chat", includeRawStdout: false },
          disclosureRevision: 2,
          allowedGuestViews: ["all", "chat_only", "activity_only"],
        },
      },
    ];

    for (const tc of inconsistentBacklogPages) {
      let serveBadPage2 = true;
      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            if (url.includes("afterSeq=0")) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: page1Events,
                  nextCursor: 500,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                  disclosureRevision: 2,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            if (url.includes("afterSeq=500")) {
              if (serveBadPage2) {
                return { ok: true, status: 200, json: async () => tc.body };
              }
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: page2Events,
                  nextCursor: 504,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                  disclosureRevision: 2,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: [],
                nextCursor: 504,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_r11_backlog", "tok_r11_backlog");
      h.api.setDisclosureLevel("activity_plus_chat");

      // Snapshot mode rejects without committing or advancing maxSeenSeq
      const snapRes = await h.api.fetchAuthorizedBacklog(h.api.getState().syncEpoch, {
        rebuildSnapshot: true,
        replaceSameSeq: true,
      });
      expect(snapRes.complete, tc.label).toBe(false);
      expect(snapRes.failed, tc.label).toBe(true);
      expect(snapRes.invalidPage, tc.label).toBe(true);
      expect(h.api.getState().maxSeenSeq, tc.label).toBe(0);
      expect(h.api.getState().received.length, tc.label).toBe(0);

      // End-to-end resync retries cleanly once page 2 becomes valid
      h.scheduledTimeouts.length = 0;
      await h.api.resyncAfterDisclosureChange();
      expect(h.api.getState().disclosureResyncPending, tc.label).toBe(true);
      expect(h.api.getState().received.length, tc.label).toBe(0);

      const retryTimer = h.scheduledTimeouts.find((t) => !t.cleared && t.ms === 300);
      expect(retryTimer, tc.label).toBeDefined();
      serveBadPage2 = false;
      retryTimer!.fn();
      await new Promise((r) => setTimeout(r, 30));

      expect(h.api.getState().disclosureResyncPending, tc.label).toBe(false);
      expect(h.api.getState().maxSeenSeq, tc.label).toBe(504);
      expect(h.api.getState().received.length, tc.label).toBe(504);
    }
  });

  test("Astra R12-1: forged client-only firstSeq/latestSeq on wire events cannot advance maxSeenSeq or snapshotMaxSeq across polling, backlog pagination, SSE, or direct dedup", async () => {
    const makeEv = (seq: number, extra: Record<string, unknown> = {}) => ({
      id: `r12_ev_${seq}`,
      seq,
      kind: "activity",
      ts: 40_000 + seq,
      payload: { toolName: "bash", summary: `Step ${seq}`, suppressedFields: [] },
      redactions: { count: 0, categories: [] },
      ...extra,
    });
    const validEvents = [1, 2, 3, 4, 5].map((seq) => makeEv(seq));
    const disclosureMeta = {
      disclosureLevel: "activity_plus_chat",
      disclosure: { level: "activity_plus_chat", includeRawStdout: false },
      disclosureRevision: 1,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    };

    const forgedRowCases: Array<{ label: string; extra: Record<string, unknown> }> = [
      { label: "forged latestSeq: 500 on seq: 1 (exact Astra repro)", extra: { latestSeq: 500 } },
      { label: "forged firstSeq: 500 on seq: 1", extra: { firstSeq: 500 } },
      { label: "forged firstSeq: 0 and latestSeq: 500 on seq: 1", extra: { firstSeq: 0, latestSeq: 500 } },
      { label: "matching client-only firstSeq/latestSeq on wire event", extra: { firstSeq: 1, latestSeq: 1 } },
    ];

    // Part A: pollIncrementalEvents() rejects pages whose wire events carry firstSeq/latestSeq
    // without advancing maxSeenSeq (0 -> 500) or skipping events 2+.
    for (const tc of forgedRowCases) {
      let serveForged = true;
      const requestedAfterSeqs: number[] = [];

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: disclosureMeta.disclosure,
                disclosureRevision: disclosureMeta.disclosureRevision,
                allowedGuestViews: disclosureMeta.allowedGuestViews,
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const m = /afterSeq=(\d+)/.exec(url);
            const afterSeq = m ? Number(m[1]) : 0;
            requestedAfterSeqs.push(afterSeq);
            if (serveForged) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: [makeEv(1, tc.extra)],
                  nextCursor: 1,
                  ...disclosureMeta,
                }),
              };
            }
            const slice = validEvents.filter((ev) => ev.seq > afterSeq);
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: slice,
                nextCursor: slice.length > 0 ? slice[slice.length - 1]!.seq : afterSeq,
                ...disclosureMeta,
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_r12_poll", "tok_r12_poll");
      h.api.setDisclosureLevel("activity_plus_chat");
      h.api.setSseErrored(true);
      h.scheduledTimeouts.length = 0;

      // Poll #1 receives forged wire row with nextCursor: 1 -> MUST reject and keep maxSeenSeq at 0
      await h.api.pollIncrementalEvents({ waitMs: 20000 });
      expect(requestedAfterSeqs, tc.label).toEqual([0]);
      expect(h.api.getState().maxSeenSeq, tc.label).toBe(0);
      expect(h.api.getState().received.length, tc.label).toBe(0);
      expect(h.scheduledTimeouts.filter((t) => t.ms === 50).length, tc.label).toBe(0);

      // Poll #2 from afterSeq=0 recovers events 1..5 without skipping events 2+
      serveForged = false;
      await h.api.pollIncrementalEvents({ waitMs: 20000 });
      expect(requestedAfterSeqs, tc.label).toEqual([0, 0]);
      expect(h.api.getState().maxSeenSeq, tc.label).toBe(5);
      expect(h.api.getState().received.map((e) => e.seq), tc.label).toEqual([1, 2, 3, 4, 5]);
    }

    // Part B: fetchAuthorizedBacklog() (snapshot mode, non-snapshot mode, and full resync retry)
    // rejects pages with client-only firstSeq/latestSeq so snapshotMaxSeq/maxSeenSeq NEVER jumps to 500
    // and events 2+ are NEVER skipped on retry.
    for (const tc of forgedRowCases) {
      let serveForged = true;
      const requestedAfterSeqs: number[] = [];

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: disclosureMeta.disclosure,
                disclosureRevision: disclosureMeta.disclosureRevision,
                allowedGuestViews: disclosureMeta.allowedGuestViews,
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const m = /afterSeq=(\d+)/.exec(url);
            const afterSeq = m ? Number(m[1]) : 0;
            requestedAfterSeqs.push(afterSeq);
            if (serveForged) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: [makeEv(1, tc.extra)],
                  nextCursor: 1,
                  ...disclosureMeta,
                }),
              };
            }
            const slice = validEvents.filter((ev) => ev.seq > afterSeq);
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: slice,
                nextCursor: slice.length > 0 ? slice[slice.length - 1]!.seq : afterSeq,
                ...disclosureMeta,
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_r12_backlog", "tok_r12_backlog");
      h.api.setDisclosureLevel("activity_plus_chat");

      // Snapshot mode rejects without committing or jumping snapshotMaxSeq/maxSeenSeq to 500
      const snapRes = await h.api.fetchAuthorizedBacklog(h.api.getState().syncEpoch, {
        rebuildSnapshot: true,
        replaceSameSeq: true,
      });
      expect(snapRes.complete, tc.label).toBe(false);
      expect(snapRes.failed, tc.label).toBe(true);
      expect(snapRes.invalidPage, tc.label).toBe(true);
      expect(h.api.getState().maxSeenSeq, tc.label).toBe(0);
      expect(h.api.getState().received.length, tc.label).toBe(0);

      // Non-snapshot mode also rejects without advancing maxSeenSeq
      const nonSnapRes = await h.api.fetchAuthorizedBacklog(h.api.getState().syncEpoch);
      expect(nonSnapRes.complete, tc.label).toBe(false);
      expect(nonSnapRes.failed, tc.label).toBe(true);
      expect(nonSnapRes.invalidPage, tc.label).toBe(true);
      expect(h.api.getState().maxSeenSeq, tc.label).toBe(0);
      expect(h.api.getState().received.length, tc.label).toBe(0);

      // End-to-end resync retries cleanly once the page is valid and delivers events 1..5
      h.scheduledTimeouts.length = 0;
      await h.api.resyncAfterDisclosureChange();
      expect(h.api.getState().disclosureResyncPending, tc.label).toBe(true);
      expect(h.api.getState().maxSeenSeq, tc.label).toBe(0);

      const retryTimer = h.scheduledTimeouts.find((t) => !t.cleared && t.ms === 300);
      expect(retryTimer, tc.label).toBeDefined();
      serveForged = false;
      retryTimer!.fn();
      await new Promise((r) => setTimeout(r, 30));

      expect(h.api.getState().disclosureResyncPending, tc.label).toBe(false);
      expect(h.api.getState().maxSeenSeq, tc.label).toBe(5);
      expect(h.api.getState().received.map((e) => e.seq), tc.label).toEqual([1, 2, 3, 4, 5]);
      expect(requestedAfterSeqs.every((seq) => seq <= 5), tc.label).toBe(true);
    }

    // Part C: SSE stream_event rejects forged client-only firstSeq/latestSeq (both live and buffered),
    // and direct addEventDedup() strips client-only sequence fields and derives them strictly from seq.
    {
      let releaseResyncPage!: () => void;
      let holdResyncPage = false;

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: disclosureMeta.disclosure,
                disclosureRevision: disclosureMeta.disclosureRevision,
                allowedGuestViews: disclosureMeta.allowedGuestViews,
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            if (holdResyncPage) {
              await new Promise<void>((resolve) => {
                releaseResyncPage = resolve;
              });
              holdResyncPage = false;
            }
            const m = /afterSeq=(\d+)/.exec(url);
            const afterSeq = m ? Number(m[1]) : 0;
            const slice = afterSeq === 0 ? [makeEv(1), makeEv(2)] : [];
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: slice,
                nextCursor: slice.length > 0 ? slice[slice.length - 1]!.seq : afterSeq,
                ...disclosureMeta,
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_r12_sse", "tok_r12_sse");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 25));

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      emitSse("disclosure", {
        level: disclosureMeta.disclosureLevel,
        allowedGuestViews: disclosureMeta.allowedGuestViews,
        disclosureRevision: disclosureMeta.disclosureRevision,
      });
      await new Promise((r) => setTimeout(r, 25));
      expect(h.api.getState().maxSeenSeq).toBe(2);

      // Live SSE frame carrying forged latestSeq/firstSeq is rejected cleanly
      emitSse("stream_event", makeEv(3, { latestSeq: 500 }));
      emitSse("stream_event", makeEv(3, { firstSeq: 500 }));
      expect(h.api.getState().maxSeenSeq).toBe(2);
      expect(h.api.getState().received.map((e) => e.seq)).toEqual([1, 2]);

      // Valid SSE frame seq 3 is accepted and advances maxSeenSeq strictly to 3
      emitSse("stream_event", makeEv(3));
      expect(h.api.getState().maxSeenSeq).toBe(3);
      expect(h.api.getState().received.map((e) => e.seq)).toEqual([1, 2, 3]);

      // Buffered SSE frame during disclosure resync carrying forged latestSeq is also dropped
      holdResyncPage = true;
      const resyncPromise = h.api.resyncAfterDisclosureChange();
      await new Promise((r) => setTimeout(r, 15));
      expect(h.api.getState().disclosureResyncPending).toBe(true);
      emitSse("stream_event", makeEv(4, { latestSeq: 500 }));
      expect(h.api.getState().activeResyncLiveBuffer.length).toBe(0);
      emitSse("stream_event", makeEv(4));
      expect(h.api.getState().activeResyncLiveBuffer.length).toBe(1);
      releaseResyncPage();
      await resyncPromise;
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      expect(h.api.getState().maxSeenSeq).toBe(4);
      expect(h.api.getState().received.map((e) => e.seq)).toEqual([1, 2, 4]);

      // Direct addEventDedup() defense-in-depth strips forged firstSeq/latestSeq and derives both from seq
      const added = h.api.addEventDedup(makeEv(5, { firstSeq: 0, latestSeq: 500 }));
      expect(added).toBe(true);
      expect(h.api.getState().maxSeenSeq).toBe(5);
      const stored5 = h.api.getState().received.find((e) => e.id === "r12_ev_5") as
        | { seq?: number; firstSeq?: number; latestSeq?: number }
        | undefined;
      expect(stored5?.seq).toBe(5);
      expect(stored5?.firstSeq).toBe(5);
      expect(stored5?.latestSeq).toBe(5);
    }
  });

  test("Astra R13-1: malformed chat attachment and wire event payloads are rejected before advancing cursor across polling, backlog, and SSE, and renderChatCard guards non-object entries", async () => {
    const disclosureMeta = {
      disclosureLevel: "activity_plus_chat",
      disclosure: { level: "activity_plus_chat", includeRawStdout: false },
      disclosureRevision: 1,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    };

    const validChat = (seq: number) => ({
      id: `r13_chat_${seq}`,
      seq,
      kind: "chat",
      ts: 50_000 + seq,
      payload: {
        role: "assistant",
        speaker: { name: "Assistant", kind: "agent" },
        text: `Clean chat ${seq}`,
        attachments: [
          {
            id: `att_${seq}`,
            name: `shot_${seq}.png`,
            mimeType: "image/png",
            kind: "image",
            summary: `Summary ${seq}`,
            shared: false,
          },
        ],
      },
      redactions: { count: 0, categories: [] },
    });

    const malformedCases: Array<{ label: string; badRow: Record<string, unknown> }> = [
      {
        label: "chat row with attachments: [null] (exact Astra repro)",
        badRow: {
          id: "r13_bad_null_att",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: {
            role: "assistant",
            speaker: { name: "Assistant", kind: "agent" },
            text: "Broken attachment",
            attachments: [null],
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat row with non-object attachment primitive",
        badRow: {
          id: "r13_bad_prim_att",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: {
            role: "assistant",
            text: "Broken primitive attachment",
            attachments: ["not-an-object"],
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat row with non-array attachments",
        badRow: {
          id: "r13_bad_str_atts",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: {
            role: "assistant",
            text: "Broken attachments field",
            attachments: "not-an-array",
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat row with malformed attachment field types",
        badRow: {
          id: "r13_bad_att_field",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: {
            role: "assistant",
            text: "Broken attachment field",
            attachments: [{ id: "att_2", name: "a.png", shared: "yes" }],
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat row with non-object speaker",
        badRow: {
          id: "r13_bad_speaker",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: {
            role: "assistant",
            speaker: "Assistant",
            text: "Broken speaker",
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "subagent_summary row with non-string touchedFiles entry",
        badRow: {
          id: "r13_bad_sub",
          seq: 2,
          kind: "subagent_summary",
          ts: 50_002,
          payload: {
            childId: "sub_2",
            parentEventId: "ev_1",
            title: "Sub",
            status: "done",
            touchedFiles: [null],
            logsHidden: true,
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "wire row with null payload",
        badRow: {
          id: "r13_null_payload",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: null,
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat row with empty payload: {} (Astra R14 Finding 2)",
        badRow: {
          id: "r14_empty_chat",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: {},
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat row missing text",
        badRow: {
          id: "r14_chat_missing_text",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: { role: "assistant" },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat row with non-projected role",
        badRow: {
          id: "r14_chat_bad_role",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: { role: "system", text: "System prompt" },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "activity row with empty payload: {}",
        badRow: {
          id: "r14_empty_activity",
          seq: 2,
          kind: "activity",
          ts: 50_002,
          payload: {},
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "activity row with only { summary: 'build' } missing toolName and suppressedFields (Astra R16 Finding 2)",
        badRow: {
          id: "r16_partial_activity_summary_only",
          seq: 2,
          kind: "activity",
          ts: 50_002,
          payload: { summary: "build" },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "activity row missing suppressedFields",
        badRow: {
          id: "r16_partial_activity_no_suppressed",
          seq: 2,
          kind: "activity",
          ts: 50_002,
          payload: { toolName: "bash", summary: "build" },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "activity row with invalid suppressedFields enum value",
        badRow: {
          id: "r16_activity_bad_suppressed_enum",
          seq: 2,
          kind: "activity",
          ts: 50_002,
          payload: { toolName: "bash", summary: "build", suppressedFields: ["bogusField"] },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "file_change row with empty payload: {}",
        badRow: {
          id: "r14_empty_fc",
          seq: 2,
          kind: "file_change",
          ts: 50_002,
          payload: {},
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "file_change row missing suppressedFields",
        badRow: {
          id: "r16_fc_missing_suppressed",
          seq: 2,
          kind: "file_change",
          ts: 50_002,
          payload: { filePath: "src/app.ts", changeType: "modify" },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "file_change row with invalid suppressedFields enum value (rawStdout not allowed on file_change)",
        badRow: {
          id: "r16_fc_bad_suppressed_enum",
          seq: 2,
          kind: "file_change",
          ts: 50_002,
          payload: { filePath: "src/app.ts", changeType: "modify", suppressedFields: ["rawStdout"] },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "subagent_summary row with empty payload: {}",
        badRow: {
          id: "r14_empty_sub",
          seq: 2,
          kind: "subagent_summary",
          ts: 50_002,
          payload: {},
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "subagent_summary row with { title: 'Worker', status: 'typo' } (Astra R16 Finding 2)",
        badRow: {
          id: "r16_sub_typo_partial",
          seq: 2,
          kind: "subagent_summary",
          ts: 50_002,
          payload: { title: "Worker", status: "typo" },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "subagent_summary row with all required fields except invalid status enum 'typo'",
        badRow: {
          id: "r16_sub_typo_full",
          seq: 2,
          kind: "subagent_summary",
          ts: 50_002,
          payload: {
            parentEventId: "ev_1",
            childId: "sub_2",
            title: "Worker",
            status: "typo",
            touchedFiles: [],
            logsHidden: true,
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "subagent_summary row missing parentEventId",
        badRow: {
          id: "r16_sub_no_parent",
          seq: 2,
          kind: "subagent_summary",
          ts: 50_002,
          payload: {
            childId: "sub_2",
            title: "Worker",
            status: "running",
            touchedFiles: [],
            logsHidden: true,
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "subagent_summary row missing touchedFiles",
        badRow: {
          id: "r16_sub_no_touched",
          seq: 2,
          kind: "subagent_summary",
          ts: 50_002,
          payload: {
            parentEventId: "ev_1",
            childId: "sub_2",
            title: "Worker",
            status: "done",
            logsHidden: true,
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "subagent_summary row missing logsHidden",
        badRow: {
          id: "r16_sub_no_logs_hidden",
          seq: 2,
          kind: "subagent_summary",
          ts: 50_002,
          payload: {
            parentEventId: "ev_1",
            childId: "sub_2",
            title: "Worker",
            status: "done",
            touchedFiles: [],
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat row missing required speaker object",
        badRow: {
          id: "r16_chat_no_speaker",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: { role: "assistant", text: "Missing speaker" },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat row with invalid speaker.kind enum",
        badRow: {
          id: "r16_chat_bad_speaker_kind",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: { role: "assistant", speaker: { name: "Bot", kind: "alien" }, text: "Bad speaker kind" },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat row with attachment missing required mimeType/kind/shared",
        badRow: {
          id: "r16_chat_partial_att",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: {
            role: "assistant",
            speaker: { name: "Assistant", kind: "agent" },
            text: "Partial attachment",
            attachments: [{ id: "att_partial", name: "a.png" }],
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "goal_update row with empty payload: {}",
        badRow: {
          id: "r14_empty_goal",
          seq: 2,
          kind: "goal_update",
          ts: 50_002,
          payload: {},
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat row with off-origin attachment url (Astra R14 Finding 1)",
        badRow: {
          id: "r14_off_origin_att",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: {
            role: "assistant",
            text: "Image",
            attachments: [
              {
                id: "att_evil_1",
                name: "pixel.png",
                mimeType: "image/png",
                kind: "image",
                shared: true,
                url: "https://attacker.invalid/pixel.png",
              },
            ],
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat row with protocol-relative attachment url",
        badRow: {
          id: "r14_proto_rel_att",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: {
            role: "assistant",
            text: "Image",
            attachments: [
              {
                id: "att_evil_2",
                name: "pixel.png",
                mimeType: "image/png",
                kind: "image",
                shared: true,
                url: "//attacker.invalid/pixel.png",
              },
            ],
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat row with mismatched attachment url",
        badRow: {
          id: "r14_mismatched_att",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: {
            role: "assistant",
            text: "Image",
            attachments: [
              {
                id: "att_1",
                name: "pixel.png",
                mimeType: "image/png",
                kind: "image",
                shared: true,
                url: "/api/stream/attachments/other_id",
              },
            ],
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat row with path-traversal attachment id",
        badRow: {
          id: "r14_bad_att_id",
          seq: 2,
          kind: "chat",
          ts: 50_002,
          payload: {
            role: "assistant",
            text: "Image",
            attachments: [
              {
                id: "../secret",
                name: "pixel.png",
                mimeType: "image/png",
                kind: "image",
                shared: true,
                url: "/api/stream/attachments/..%2Fsecret",
              },
            ],
          },
          redactions: { count: 0, categories: [] },
        },
      },
    ];

    // Part A: Polling rejects malformed pages without advancing maxSeenSeq or polluting feed,
    // and recovers cleanly from the original cursor on retry.
    for (const tc of malformedCases) {
      let serveMalformed = true;
      const requestedAfterSeqs: number[] = [];

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: disclosureMeta.disclosure,
                disclosureRevision: disclosureMeta.disclosureRevision,
                allowedGuestViews: disclosureMeta.allowedGuestViews,
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const m = /afterSeq=(\d+)/.exec(url);
            const afterSeq = m ? Number(m[1]) : 0;
            requestedAfterSeqs.push(afterSeq);
            if (afterSeq === 0) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: [validChat(1)],
                  nextCursor: 1,
                  ...disclosureMeta,
                }),
              };
            }
            if (serveMalformed) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: [tc.badRow],
                  nextCursor: 2,
                  ...disclosureMeta,
                }),
              };
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: [validChat(2), validChat(3)],
                nextCursor: 3,
                ...disclosureMeta,
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_r13_poll", "tok_r13_poll");
      h.api.setDisclosureLevel("activity_plus_chat");
      h.api.setSseErrored(true);

      // Initial poll ingests seq 1 cleanly
      await h.api.pollIncrementalEvents({ waitMs: 20000 });
      expect(h.api.getState().maxSeenSeq, tc.label).toBe(1);
      expect(h.api.getState().received.map((e) => e.seq), tc.label).toEqual([1]);

      requestedAfterSeqs.length = 0;
      h.scheduledTimeouts.length = 0;

      // Poll #2 gets malformed seq 2 -> MUST reject without advancing maxSeenSeq, polluting feed, or throwing
      await h.api.pollIncrementalEvents({ waitMs: 20000 });
      expect(requestedAfterSeqs, tc.label).toEqual([1]);
      expect(h.api.getState().maxSeenSeq, tc.label).toBe(1);
      expect(h.api.getState().received.map((e) => e.seq), tc.label).toEqual([1]);
      expect(h.scheduledTimeouts.filter((t) => t.ms === 50).length, tc.label).toBe(0);
      expect(() => h.api.renderFeed(), tc.label).not.toThrow();

      // Poll #3 retries from original cursor 1 with corrected page and renders cleanly
      serveMalformed = false;
      await h.api.pollIncrementalEvents({ waitMs: 20000 });
      expect(requestedAfterSeqs, tc.label).toEqual([1, 1]);
      expect(h.api.getState().maxSeenSeq, tc.label).toBe(3);
      expect(h.api.getState().received.map((e) => e.seq), tc.label).toEqual([1, 2, 3]);
      expect(h.getEl("g-feed").innerHTML, tc.label).toContain("Clean chat 2");
      expect(h.getEl("g-feed").innerHTML, tc.label).toContain("shot_2.png");
    }

    // Part B: fetchAuthorizedBacklog (snapshot mode) rejects malformed chat row without advancing cursor
    {
      let serveMalformed = true;
      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url.startsWith("/api/stream/events")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: serveMalformed ? [validChat(1), malformedCases[0]!.badRow] : [validChat(1), validChat(2)],
                nextCursor: 2,
                hasMore: false,
                ...disclosureMeta,
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });
      h.api.setGuestAuth("g_r13_backlog", "tok_r13_backlog");
      h.api.setDisclosureLevel("activity_plus_chat");

      const badSnap = await h.api.fetchAuthorizedBacklog(h.api.getState().syncEpoch, {
        rebuildSnapshot: true,
        replaceSameSeq: true,
      });
      expect(badSnap.complete).toBe(false);
      expect(badSnap.failed).toBe(true);
      expect(badSnap.invalidPage).toBe(true);
      expect(h.api.getState().maxSeenSeq).toBe(0);
      expect(h.api.getState().received.length).toBe(0);

      serveMalformed = false;
      const okSnap = await h.api.fetchAuthorizedBacklog(h.api.getState().syncEpoch, {
        rebuildSnapshot: true,
        replaceSameSeq: true,
      });
      expect(okSnap.complete).toBe(true);
      expect(h.api.getState().maxSeenSeq).toBe(2);
      expect(h.api.getState().received.map((e) => e.seq)).toEqual([1, 2]);
    }

    // Part C: SSE stream_event (live and buffered during disclosure resync) rejects malformed chat rows
    // without advancing maxSeenSeq, polluting feed/buffer, or throwing; plus renderChatCard defensive guard.
    {
      let releaseResyncPage!: () => void;
      let holdResyncPage = false;

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: disclosureMeta.disclosure,
                disclosureRevision: disclosureMeta.disclosureRevision,
                allowedGuestViews: disclosureMeta.allowedGuestViews,
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            if (holdResyncPage) {
              await new Promise<void>((resolve) => {
                releaseResyncPage = resolve;
              });
              holdResyncPage = false;
            }
            const m = /afterSeq=(\d+)/.exec(url);
            const afterSeq = m ? Number(m[1]) : 0;
            const slice = afterSeq === 0 ? [validChat(1)] : [];
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: slice,
                nextCursor: slice.length > 0 ? slice[slice.length - 1]!.seq : afterSeq,
                ...disclosureMeta,
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_r13_sse", "tok_r13_sse");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 25));

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      emitSse("disclosure", {
        level: disclosureMeta.disclosureLevel,
        allowedGuestViews: disclosureMeta.allowedGuestViews,
        disclosureRevision: disclosureMeta.disclosureRevision,
      });
      await new Promise((r) => setTimeout(r, 25));
      expect(h.api.getState().maxSeenSeq).toBe(1);

      // Live malformed SSE frames must be rejected cleanly without advancing maxSeenSeq or throwing
      for (const tc of malformedCases) {
        expect(() => emitSse("stream_event", tc.badRow), tc.label).not.toThrow();
      }
      expect(h.api.getState().maxSeenSeq).toBe(1);
      expect(h.api.getState().received.map((e) => e.seq)).toEqual([1]);

      // Subsequent valid SSE chat row seq 2 is accepted and rendered
      emitSse("stream_event", validChat(2));
      expect(h.api.getState().maxSeenSeq).toBe(2);
      expect(h.api.getState().received.map((e) => e.seq)).toEqual([1, 2]);
      expect(h.getEl("g-feed").innerHTML).toContain("Clean chat 2");

      // Buffered SSE frame with attachments: [null] during resync is rejected
      holdResyncPage = true;
      const resyncPromise = h.api.resyncAfterDisclosureChange();
      await new Promise((r) => setTimeout(r, 15));
      expect(h.api.getState().disclosureResyncPending).toBe(true);
      emitSse("stream_event", {
        ...malformedCases[0]!.badRow,
        seq: 3,
      });
      expect(h.api.getState().activeResyncLiveBuffer.length).toBe(0);
      emitSse("stream_event", validChat(3));
      expect(h.api.getState().activeResyncLiveBuffer.length).toBe(1);
      releaseResyncPage();
      await resyncPromise;
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      expect(h.api.getState().maxSeenSeq).toBe(3);
      expect(h.api.getState().received.map((e) => e.seq)).toEqual([1, 3]);

      // Direct addEventDedup rejects malformed attachment row
      expect(h.api.addEventDedup(malformedCases[0]!.badRow)).toBe(false);
      expect(h.api.getState().maxSeenSeq).toBe(3);

      // Direct renderChatCard defensive guard handles null/non-object attachment entries without throwing
      const guestHtml = h.api.renderChatCard(
        {
          id: "defensive_chat",
          seq: 99,
          kind: "chat",
          ts: 50_099,
          payload: {
            role: "assistant",
            text: "Fallback render",
            attachments: [null, 42, { id: "att_ok", name: "ok.png", kind: "image", shared: false }],
          },
        },
        0,
        "guest",
      );
      expect(guestHtml).toContain("Fallback render");
      expect(guestHtml).toContain("ok.png");
      const hostHtml = h.api.renderChatCard(
        {
          id: "defensive_chat_host",
          seq: 100,
          kind: "chat",
          ts: 50_100,
          payload: {
            role: "assistant",
            text: "Host fallback render",
            attachments: [null, { id: "att_ok", name: "ok.png", kind: "image", shared: false }],
          },
        },
        0,
        "host",
      );
      expect(hostHtml).toContain("Host fallback render");
      expect(hostHtml).toContain("ok.png");
    }
  });

  test("Astra R14-1: off-origin, protocol-relative, mismatched, or unsafe attachment URLs/IDs are rejected before ingestion and never receive guestToken in img.src", async () => {
    const disclosureMeta = {
      disclosureLevel: "activity_plus_chat",
      disclosure: {
        level: "activity_plus_chat",
        includeRawStdout: false,
        attachmentPolicy: "auto_share",
      },
      disclosureRevision: 1,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    };

    const guestToken = "tok_r14_synthetic_guest_secret";
    const maliciousAttachments = [
      {
        label: "off-origin https url",
        att: {
          id: "att_1",
          name: "pixel.png",
          mimeType: "image/png",
          kind: "image",
          shared: true,
          url: "https://attacker.invalid/pixel.png",
        },
      },
      {
        label: "protocol-relative url",
        att: {
          id: "att_2",
          name: "pixel.png",
          mimeType: "image/png",
          kind: "image",
          shared: true,
          url: "//attacker.invalid/pixel.png",
        },
      },
      {
        label: "mismatched same-origin attachment id in url",
        att: {
          id: "att_3",
          name: "pixel.png",
          mimeType: "image/png",
          kind: "image",
          shared: true,
          url: "/api/stream/attachments/att_other",
        },
      },
      {
        label: "query injection in attachment url",
        att: {
          id: "att_4",
          name: "pixel.png",
          mimeType: "image/png",
          kind: "image",
          shared: true,
          url: "/api/stream/attachments/att_4?extra=1",
        },
      },
      {
        label: "fragment injection in attachment url",
        att: {
          id: "att_5",
          name: "pixel.png",
          mimeType: "image/png",
          kind: "image",
          shared: true,
          url: "/api/stream/attachments/att_5#frag",
        },
      },
      {
        label: "off-origin url even when shared is false",
        att: {
          id: "att_6",
          name: "pixel.png",
          mimeType: "image/png",
          kind: "image",
          shared: false,
          url: "https://attacker.invalid/pixel.png",
        },
      },
      {
        label: "unsafe slash in attachment id",
        att: {
          id: "sub/att_7",
          name: "pixel.png",
          mimeType: "image/png",
          kind: "image",
          shared: true,
          url: "/api/stream/attachments/sub%2Fatt_7",
        },
      },
      {
        label: "missing attachment id",
        att: {
          name: "pixel.png",
          mimeType: "image/png",
          kind: "image",
          shared: true,
          url: "https://attacker.invalid/pixel.png",
        },
      },
      {
        label: "shared true with omitted url",
        att: {
          id: "att_9",
          name: "pixel.png",
          mimeType: "image/png",
          kind: "image",
          shared: true,
        },
      },
    ];

    const h = createGuestHarness({
      fetchImpl: async () => ({ ok: false, status: 404, json: async () => ({}) }),
    });
    h.api.setGuestAuth("g_r14_att", guestToken);
    h.api.setDisclosureLevel("activity_plus_chat");
    h.api.applyStatusSnapshot({
      state: "active",
      ...disclosureMeta,
      activeFiles: [],
    });

    for (const tc of maliciousAttachments) {
      expect(h.api.isValidWireAttachment(tc.att), tc.label).toBe(false);
      const added = h.api.addEventDedup({
        id: `ev_${tc.label}`,
        seq: 1,
        kind: "chat",
        ts: 60_001,
        payload: {
          role: "assistant",
          text: "Should be rejected",
          attachments: [tc.att],
        },
        redactions: { count: 0, categories: [] },
      });
      expect(added, tc.label).toBe(false);
    }
    expect(h.api.getState().received.length).toBe(0);
    expect(h.api.getState().maxSeenSeq).toBe(0);
    h.api.renderFeed();
    expect(h.createdImages.length).toBe(0);

    // Valid shared image attachment hydrates ONLY via fixed same-origin route derived from validated att.id
    const validAtt = {
      id: "att_safe-123",
      name: "diagram.png",
      mimeType: "image/png",
      kind: "image",
      summary: "Architecture diagram",
      shared: true,
      url: "/api/stream/attachments/att_safe-123",
    };
    expect(h.api.isValidWireAttachment(validAtt)).toBe(true);
    expect(
      h.api.addEventDedup({
        id: "ev_valid_att",
        seq: 2,
        kind: "chat",
        ts: 60_002,
        payload: {
          role: "assistant",
          speaker: { name: "Assistant", kind: "agent" },
          text: "Clean shared image",
          attachments: [validAtt],
        },
        redactions: { count: 0, categories: [] },
      }),
    ).toBe(true);
    h.api.renderFeed();
    expect(h.createdImages.length).toBe(1);
    expect(h.createdImages[0]!.src).toBe(
      `https://guest.example.test/api/stream/attachments/att_safe-123?token=${encodeURIComponent(guestToken)}`,
    );
    expect(h.createdImages[0]!.alt).toBe("Architecture diagram");

    // Defense-in-depth: even if stored attachment url is mutated post-ingestion to off-origin,
    // renderFeed refuses to hydrate or leak guestToken to img.src.
    const storedEv = h.api.getState().received[0] as {
      payload: { attachments: Array<{ url?: string }> };
    };
    storedEv.payload.attachments[0]!.url = "https://attacker.invalid/leak.png";
    h.createdImages.length = 0;
    h.api.renderFeed();
    expect(h.createdImages.length).toBe(0);
    expect(h.getEl("g-feed").innerHTML).not.toContain("data-img-slot");
    expect(h.getEl("g-feed").innerHTML).not.toContain("attacker.invalid");
    expect(h.getEl("g-feed").innerHTML).not.toContain(guestToken);
  });

  test("Astra R14-2: chat row with extra non-string summary/command/title/diffSummary ({ toString: null } / null-proto) never throws during file filtering, search, or rendering", async () => {
    const h = createGuestHarness({
      fetchImpl: async () => ({ ok: false, status: 404, json: async () => ({}) }),
    });
    h.api.setGuestAuth("g_r14_filter", "tok_r14_filter");
    h.api.setDisclosureLevel("activity_plus_chat");
    h.api.applyStatusSnapshot({
      state: "active",
      disclosureLevel: "activity_plus_chat",
      disclosure: { level: "activity_plus_chat", includeRawStdout: false },
      disclosureRevision: 1,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
      activeFiles: ["src/app.ts", "src/other.ts"],
    });

    const nullProtoPoison = Object.assign(Object.create(null), { toString: null });
    const plainPoison = { toString: null };

    const matchingChat = {
      id: "r14_chat_match",
      seq: 1,
      kind: "chat",
      ts: 70_001,
      payload: {
        role: "assistant",
        speaker: { name: "Assistant", kind: "agent" },
        text: "Updated src/app.ts cleanly",
        summary: nullProtoPoison,
        command: plainPoison,
        title: Object.create(null),
        diffSummary: plainPoison,
      },
      redactions: { count: 0, categories: [] },
    };
    const nonMatchingChat = {
      id: "r14_chat_nomatch",
      seq: 2,
      kind: "chat",
      ts: 70_002,
      payload: {
        role: "user",
        speaker: { name: "User", kind: "human" },
        text: "Unrelated question",
        summary: plainPoison,
        command: nullProtoPoison,
        title: plainPoison,
        diffSummary: nullProtoPoison,
      },
      redactions: { count: 0, categories: [] },
    };

    expect(h.api.addEventDedup(matchingChat)).toBe(true);
    expect(h.api.addEventDedup(nonMatchingChat)).toBe(true);

    // Activate file filter and verify rendering & filter predicates never throw
    expect(() => h.api.toggleFileFilter("src/app.ts")).not.toThrow();
    expect(h.api.eventMatchesFile(matchingChat, "src/app.ts")).toBe(true);
    expect(h.api.eventMatchesFile(nonMatchingChat, "src/app.ts")).toBe(false);
    expect(h.api.eventMatchesQuery(matchingChat, "app.ts")).toBe(true);
    expect(h.api.eventMatchesQuery(nonMatchingChat, "app.ts")).toBe(false);

    expect(() => h.api.renderFeed()).not.toThrow();
    expect(h.getEl("g-feed").innerHTML).toContain("Updated src/app.ts cleanly");
    expect(h.getEl("g-feed").innerHTML).not.toContain("Unrelated question");

    // Switch to a non-matching file filter and verify empty-state render also succeeds
    expect(() => h.api.toggleFileFilter("src/other.ts")).not.toThrow();
    expect(() => h.api.renderFeed()).not.toThrow();
    expect(h.getEl("g-feed").innerHTML).not.toContain("Updated src/app.ts cleanly");
  });

  test("Astra R15-1: stale fetchActiveShare response cannot overwrite confirmed disclosure change, stopShare, or trigger reauth", async () => {
    const html = renderLauncherPickerHtml({
      bootstrapMode: true,
      workspaceName: "disclosure-race-ws",
      tunnelAvailable: false,
    });

    for (const staleOutcome of ["old_level", "stale_inactive", "stale_401"] as const) {
      let currentLevel = "activity_plus_chat";
      let holdNextActiveRead = false;
      let heldActiveSignal: AbortSignal | undefined;
      let resolveHeldActive: ((val: { ok: boolean; status: number; json: () => Promise<unknown> }) => void) | null = null;
      let activeCalls = 0;

      const makeShare = (level: string) => ({
        shareId: "shr_r14_1",
        title: "Synthetic Session",
        agent: "claude",
        disclosureLevel: level,
        admissionMode: "manual",
        localUrl: "http://127.0.0.1:4321/s/demo",
        shareUrl: "http://127.0.0.1:4321/s/demo",
        hostUiUrl: "http://127.0.0.1:4321/host/demo",
        expiresAt: Date.now() + 3_600_000,
        pendingKnocks: [],
      });

      const h = createPickerHarness({
        html,
        hash: "#bootstrap=boot_r14_1",
        useFakeTimeouts: true,
        fetchImpl: async (url, init) => {
          if (url === "/api/launcher/bootstrap") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                sessionBearer: "bearer_r14_1",
                expiresAt: Date.now() + 600_000,
              }),
            };
          }
          if (url === "/api/launcher/sessions") {
            return { ok: true, status: 200, json: async () => ({ sessions: [], ambiguous: false }) };
          }
          if (url === "/api/launcher/consents") {
            return { ok: true, status: 200, json: async () => ({ consents: [] }) };
          }
          if (url === "/api/host/shares/shr_r14_1/disclosure") {
            const parsed = JSON.parse(String(init?.body ?? "{}")) as { level?: string };
            if (parsed.level) currentLevel = parsed.level;
            return { ok: true, status: 200, json: async () => ({ ok: true, disclosureLevel: currentLevel }) };
          }
          if (url === "/api/host/shares/shr_r14_1/stop") {
            return { ok: true, status: 200, json: async () => ({ ok: true }) };
          }
          if (url === "/api/launcher/active") {
            activeCalls += 1;
            if (holdNextActiveRead) {
              holdNextActiveRead = false;
              heldActiveSignal = init?.signal ?? undefined;
              return await new Promise((resolve) => {
                resolveHeldActive = resolve;
              });
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                active: true,
                share: makeShare(currentLevel),
                pendingKnocks: [],
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      // Wait for initial bootstrap + refreshAll
      for (let i = 0; i < 20 && activeCalls < 1; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(h.api.getState().authState, staleOutcome).toBe("ready");
      expect(h.api.getState().activeShare?.disclosureLevel, staleOutcome).toBe("activity_plus_chat");

      // 1. Start an older periodic fetchActiveShare() read (in flight while disclosure is still activity_plus_chat)
      holdNextActiveRead = true;
      const staleReadPromise = h.api.fetchActiveShare();
      for (let i = 0; i < 20 && !resolveHeldActive; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(heldActiveSignal, staleOutcome).toBeDefined();
      expect(heldActiveSignal!.aborted, staleOutcome).toBe(false);

      // 2. Host changes disclosure level to chat_only -> invalidates older read and confirms chat_only
      await h.api.updateLiveShareOption("disclosure", { level: "chat_only" });
      expect(heldActiveSignal!.aborted, staleOutcome).toBe(true);
      expect(await staleReadPromise, staleOutcome).toBe(false);
      expect(h.api.getState().activeShare?.disclosureLevel, staleOutcome).toBe("chat_only");

      // 3. Older /api/launcher/active response finally arrives LAST with stale payload or 401
      if (staleOutcome === "old_level") {
        resolveHeldActive!({
          ok: true,
          status: 200,
          json: async () => ({ active: true, share: makeShare("activity_plus_chat"), pendingKnocks: [] }),
        });
      } else if (staleOutcome === "stale_inactive") {
        resolveHeldActive!({
          ok: true,
          status: 200,
          json: async () => ({ active: false, share: null, pendingKnocks: [] }),
        });
      } else {
        resolveHeldActive!({
          ok: false,
          status: 401,
          json: async () => ({ error: "stale_unauthorized" }),
        });
      }
      await new Promise((r) => setTimeout(r, 15));

      // Picker MUST preserve confirmed chat_only and stay authenticated
      expect(h.api.getState().authState, staleOutcome).toBe("ready");
      expect(h.api.getState().activeShare?.disclosureLevel, staleOutcome).toBe("chat_only");

      // 4. Stale fetchActiveShare resolving after stopShare() must not resurrect activeShare
      holdNextActiveRead = true;
      resolveHeldActive = null;
      const staleBeforeStop = h.api.fetchActiveShare();
      for (let i = 0; i < 20 && !resolveHeldActive; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      await h.api.stopShare();
      expect(await staleBeforeStop, staleOutcome).toBe(false);
      resolveHeldActive!({
        ok: true,
        status: 200,
        json: async () => ({ active: true, share: makeShare("chat_only"), pendingKnocks: [] }),
      });
      await new Promise((r) => setTimeout(r, 15));
      expect(h.api.getState().activeShare, staleOutcome).toBeNull();
    }
  });

  test("Astra R15-2: stalled guest long poll times out and aborts (headers and body) so next timer tick recovers, and page teardown aborts in-flight poll", async () => {
    const makeEv = (seq: number) => ({
      id: `r14_ev_${seq}`,
      seq,
      kind: "chat",
      ts: 60_000 + seq,
      payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: `Recovered event ${seq}` },
      redactions: { count: 0, categories: [] },
    });

    // Part A: Header stall and body stall both time out after waitMs + 10000ms, clear pollInFlight, and recover on next tick
    for (const stallMode of ["hanging_headers", "hanging_body"] as const) {
      let pollCalls = 0;
      let stallNextPoll = false;
      let stalledSignal: AbortSignal | undefined;
      let resolveLateHeaders: ((val: { ok: boolean; status: number; json: () => Promise<unknown> }) => void) | null = null;
      let resolveLateBody: ((val: unknown) => void) | null = null;

      const h = createGuestHarness({
        fetchImpl: async (url, init) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            if (!url.includes("waitMs=")) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: [],
                  nextCursor: 0,
                  disclosureLevel: "activity_plus_chat",
                  disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                  disclosureRevision: 1,
                  allowedGuestViews: ["all", "chat_only", "activity_only"],
                }),
              };
            }
            pollCalls += 1;
            if (stallNextPoll) {
              stallNextPoll = false;
              stalledSignal = init?.signal ?? undefined;
              if (stallMode === "hanging_headers") {
                return await new Promise((resolve) => {
                  resolveLateHeaders = resolve;
                });
              }
              return {
                ok: true,
                status: 200,
                json: () =>
                  new Promise((resolve) => {
                    resolveLateBody = resolve;
                  }),
              };
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: [makeEv(1)],
                nextCursor: 1,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_r14_poll", "tok_r14_poll");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 15));
      h.api.setSseErrored(true);
      h.scheduledTimeouts.length = 0;

      const pollInterval = h.scheduledIntervals.find((iv) => iv.ms === 1000 && !iv.cleared);
      expect(pollInterval, stallMode).toBeDefined();

      // Tick 1: starts long poll (waitMs=20000) which stalls in transit
      stallNextPoll = true;
      pollInterval!.fn();
      for (let i = 0; i < 20 && !stalledSignal; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(pollCalls, stallMode).toBe(1);
      expect(h.api.getState().pollInFlight, stallMode).toBe(true);
      expect(stalledSignal, stallMode).toBeDefined();
      expect(stalledSignal!.aborted, stallMode).toBe(false);

      // Tick 2 while stalled: guarded by pollInFlight (does not overlap)
      pollInterval!.fn();
      await new Promise((r) => setTimeout(r, 10));
      expect(pollCalls, stallMode).toBe(1);

      // Client-side deadline timer (20000 + 10000 = 30000ms) fires -> aborts request and resets pollInFlight
      const deadlineTimers = h.scheduledTimeouts.filter((t) => t.ms === 30000 && !t.cleared);
      expect(deadlineTimers, stallMode).toHaveLength(1);
      deadlineTimers[0]!.cleared = true;
      deadlineTimers[0]!.fn();
      await new Promise((r) => setTimeout(r, 15));

      expect(stalledSignal!.aborted, stallMode).toBe(true);
      expect(h.api.getState().pollInFlight, stallMode).toBe(false);
      expect(h.scheduledTimeouts.filter((t) => t.ms === 50 && !t.cleared), stallMode).toHaveLength(0);

      // Late completion of stalled request must not corrupt state or throw
      if (resolveLateHeaders) {
        resolveLateHeaders({
          ok: true,
          status: 200,
          json: async () => ({ events: [makeEv(99)], nextCursor: 99 }),
        });
      }
      if (resolveLateBody) {
        resolveLateBody({ events: [makeEv(99)], nextCursor: 99 });
      }
      await new Promise((r) => setTimeout(r, 15));
      expect(h.api.getState().maxSeenSeq, stallMode).toBe(0);

      // Tick 3: fresh poll executes cleanly and delivers recovered event 1
      pollInterval!.fn();
      for (let i = 0; i < 20 && h.api.getState().maxSeenSeq < 1; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(pollCalls, stallMode).toBe(2);
      expect(h.api.getState().pollInFlight, stallMode).toBe(false);
      expect(h.api.getState().maxSeenSeq, stallMode).toBe(1);
      expect(h.api.getState().received.map((e) => e.seq), stallMode).toEqual([1]);
      expect(h.scheduledTimeouts.filter((t) => t.ms === 30000 && !t.cleared), stallMode).toHaveLength(0);
    }

    // Part B: Page teardown (pagehide, with or without preceding beforeunload) aborts an in-flight long poll and clears timers,
    // while beforeunload alone does NOT prematurely abort the live poll (navigation may be canceled).
    for (const teardownMode of ["pagehide", "beforeunload_then_pagehide"] as const) {
      let inFlightSignal: AbortSignal | undefined;

      const h = createGuestHarness({
        fetchImpl: async (url, init) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events") && url.includes("waitMs=")) {
            inFlightSignal = init?.signal ?? undefined;
            return await new Promise(() => {});
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: [],
              nextCursor: 0,
              disclosureLevel: "activity_plus_chat",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 1,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
            }),
          };
        },
      });

      h.api.setGuestAuth("g_r14_teardown", "tok_r14_teardown");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 15));
      h.api.setSseErrored(true);
      h.scheduledTimeouts.length = 0;

      const pollInterval = h.scheduledIntervals.find((iv) => iv.ms === 1000 && !iv.cleared);
      expect(pollInterval, teardownMode).toBeDefined();
      pollInterval!.fn();
      for (let i = 0; i < 20 && !inFlightSignal; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(h.api.getState().pollInFlight, teardownMode).toBe(true);
      expect(inFlightSignal!.aborted, teardownMode).toBe(false);

      if (teardownMode === "beforeunload_then_pagehide") {
        h.dispatchWinEvent("beforeunload");
        await new Promise((r) => setTimeout(r, 10));
        expect(inFlightSignal!.aborted, teardownMode).toBe(false);
        expect(h.api.getState().pollInFlight, teardownMode).toBe(true);
        expect(h.api.getState().fallbackPollTimer, teardownMode).not.toBeNull();
      }

      h.dispatchWinEvent("pagehide", { persisted: false });
      await new Promise((r) => setTimeout(r, 15));

      expect(inFlightSignal!.aborted, teardownMode).toBe(true);
      expect(h.api.getState().pollInFlight, teardownMode).toBe(false);
      expect(h.api.getState().fallbackPollTimer, teardownMode).toBeNull();
      expect(h.scheduledTimeouts.filter((t) => t.ms === 30000 && !t.cleared), teardownMode).toHaveLength(0);
      expect(h.scheduledTimeouts.filter((t) => t.ms === 50 && !t.cleared), teardownMode).toHaveLength(0);
    }
  });

  test("Astra R16-1: 403 terminal poll response with stalling /api/info (headers or body) releases pollInFlight immediately, bounds /api/info by deadline, settles stopped state, and aborts on teardown", async () => {
    // Part A: /api/stream/events returns 403 ("Approved guest token required") and /api/info stalls on headers or body.
    // The poll releases pollInFlight and cleans up its 30000ms timer immediately, while /api/info stays bounded by the 10000ms info deadline.
    for (const stallMode of ["hanging_headers", "hanging_body"] as const) {
      const label = `${stallMode}:info_deadline`;
      let infoSignal: AbortSignal | undefined;
      let infoCalls = 0;

      const h = createGuestHarness({
        fetchImpl: async (url, init) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url === "/api/info") {
            infoCalls += 1;
            infoSignal = init?.signal ?? undefined;
            if (stallMode === "hanging_headers") {
              return await new Promise(() => {});
            }
            return {
              ok: true,
              status: 200,
              json: () => new Promise(() => {}),
            };
          }
          if (url.startsWith("/api/stream/events") && url.includes("waitMs=")) {
            return {
              ok: false,
              status: 403,
              json: async () => ({ error: "Approved guest token required" }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: [],
              nextCursor: 0,
              disclosureLevel: "activity_plus_chat",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 1,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
            }),
          };
        },
      });

      h.api.setGuestAuth("g_r16_term", "tok_r16_term");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 15));
      h.api.setSseErrored(true);
      h.scheduledTimeouts.length = 0;

      const pollInterval = h.scheduledIntervals.find((iv) => iv.ms === 1000 && !iv.cleared);
      expect(pollInterval, label).toBeDefined();

      pollInterval!.fn();
      for (let i = 0; i < 20 && infoCalls < 1; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(infoCalls, label).toBe(1);
      expect(h.api.getState().pollInFlight, label).toBe(false);
      expect(h.api.getState().streamState, label).toBe("stopped");
      expect(h.getEl("g-status-text").textContent, label).toBe("STOPPED");
      expect(infoSignal, label).toBeDefined();
      expect(infoSignal!.aborted, label).toBe(false);
      expect(h.scheduledTimeouts.filter((t) => t.ms === 30000 && !t.cleared), label).toHaveLength(0);

      const deadlineTimers = h.scheduledTimeouts.filter((t) => t.ms === 10000 && !t.cleared);
      expect(deadlineTimers, label).toHaveLength(1);
      deadlineTimers[0]!.cleared = true;
      deadlineTimers[0]!.fn();
      await new Promise((r) => setTimeout(r, 15));

      expect(infoSignal!.aborted, label).toBe(true);
      expect(h.api.getState().streamState, label).toBe("stopped");
      expect(h.getEl("g-wait").textContent, label).toBe("切断されました");
      expect(h.api.getState().pollInFlight, label).toBe(false);
      expect(h.scheduledTimeouts.filter((t) => (t.ms === 10000 || t.ms === 30000) && !t.cleared), label).toHaveLength(0);
    }

    // Part B: Page teardown (pagehide, with or without preceding beforeunload) aborts an in-flight terminal /api/info lookup while pollInFlight is already false
    for (const teardownMode of ["pagehide", "beforeunload_then_pagehide"] as const) {
      let infoSignal: AbortSignal | undefined;
      let infoCalls = 0;

      const h = createGuestHarness({
        fetchImpl: async (url, init) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url === "/api/info") {
            infoCalls += 1;
            infoSignal = init?.signal ?? undefined;
            return await new Promise(() => {});
          }
          if (url.startsWith("/api/stream/events") && url.includes("waitMs=")) {
            return {
              ok: false,
              status: 403,
              json: async () => ({ error: "Approved guest token required" }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: [],
              nextCursor: 0,
              disclosureLevel: "activity_plus_chat",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 1,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
            }),
          };
        },
      });

      h.api.setGuestAuth("g_r16_td", "tok_r16_td");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 15));
      h.api.setSseErrored(true);
      h.scheduledTimeouts.length = 0;

      const pollInterval = h.scheduledIntervals.find((iv) => iv.ms === 1000 && !iv.cleared);
      expect(pollInterval, teardownMode).toBeDefined();
      pollInterval!.fn();
      for (let i = 0; i < 20 && infoCalls < 1; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(h.api.getState().pollInFlight, teardownMode).toBe(false);
      expect(infoSignal!.aborted, teardownMode).toBe(false);

      if (teardownMode === "beforeunload_then_pagehide") {
        h.dispatchWinEvent("beforeunload");
        await new Promise((r) => setTimeout(r, 10));
        expect(infoSignal!.aborted, teardownMode).toBe(false);
      }

      h.dispatchWinEvent("pagehide", { persisted: false });
      await new Promise((r) => setTimeout(r, 15));

      expect(infoSignal!.aborted, teardownMode).toBe(true);
      expect(h.api.getState().pollInFlight, teardownMode).toBe(false);
      expect(h.scheduledTimeouts.filter((t) => (t.ms === 10000 || t.ms === 30000) && !t.cleared), teardownMode).toHaveLength(0);
    }
  });

  test("Astra R16-2: isValidStreamEventsPage rejects one-row cursor-0 partial/invalid-enum projected rows and accepts all valid server-emitted ProjectedStreamEvent kinds", () => {
    const h = createGuestHarness({
      fetchImpl: async () => ({ ok: false, status: 404, json: async () => ({}) }),
    });

    // Exact Astra repros: one-row page at cursor 0 with nextCursor: 1
    expect(
      h.api.isValidStreamEventsPage(
        {
          events: [{ id: "a1", seq: 1, ts: 1000, kind: "activity", payload: { summary: "build" } }],
          nextCursor: 1,
        },
        0,
      ),
    ).toBe(false);
    expect(
      h.api.isValidStreamEventsPage(
        {
          events: [{ id: "s1", seq: 1, ts: 1000, kind: "subagent_summary", payload: { title: "Worker", status: "typo" } }],
          nextCursor: 1,
        },
        0,
      ),
    ).toBe(false);

    // Positive control: real SharedStreamSession projected events across all 5 kinds MUST pass validation
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat", attachmentPolicy: "auto_share" },
    });
    const guest = session.knock({ guestName: "SchemaCheckGuest" });
    const now = Date.now();
    session.ingest({ id: "g1", ts: now, kind: "goal_update", goal: "Verify schema" });
    session.ingest({ id: "t1", ts: now + 1, kind: "tool_call", toolName: "Read", summary: "" });
    session.ingest({ id: "f1", ts: now + 2, kind: "file_change", filePath: "src/app.ts", changeType: "modify" });
    session.ingest({
      id: "m1",
      ts: now + 3,
      kind: "message",
      role: "assistant",
      text: "Here is the file",
      attachments: [
        {
          id: "raw-att-1",
          name: "diagram.png",
          mimeType: "image/png",
          kind: "image",
          dataBase64: Buffer.from("synthetic-png").toString("base64"),
        },
      ],
    });
    session.ingest({
      id: "sub1",
      ts: now + 4,
      kind: "subagent_event",
      parentEventId: "t1",
      childId: "child-1",
      title: "Worker",
      status: "done",
      touchedFiles: ["src/app.ts"],
    });

    const projected = session.getRecentEventsForGuest(guest.guestId, { afterSeq: 0, limit: 50, direction: "forward" });
    expect(projected.map((e) => e.kind)).toEqual([
      "goal_update",
      "activity",
      "file_change",
      "chat",
      "subagent_summary",
    ]);
    expect(
      h.api.isValidStreamEventsPage(
        {
          events: projected,
          nextCursor: projected[projected.length - 1]!.seq,
        },
        0,
      ),
    ).toBe(true);
  });

  test("Astra R16-3: older overlapping fetchSessions response carrying pin A cannot roll back rotated pin B, snapshotId, or history preview", async () => {
    const html = renderLauncherPickerHtml({
      bootstrapMode: true,
      workspaceName: "sessions-race-ws",
      tunnelAvailable: false,
    });

    const sharedIdentity = "ident_same_inode_r16";
    const makeSession = (pin: string) => ({
      id: "sess_1",
      pin,
      identityHash: sharedIdentity,
      agent: "claude",
      title: "Synthetic Session",
      workspaceMatch: true,
      matchesWorkspace: true,
      updatedAt: Date.now(),
    });

    let sessionsCallIndex = 0;
    let olderSignal: AbortSignal | undefined;
    let resolveOlderSessions: ((val: { ok: boolean; status: number; json: () => Promise<unknown> }) => void) | null = null;
    let newerSignal: AbortSignal | undefined;
    let resolveNewerSessions: ((val: { ok: boolean; status: number; json: () => Promise<unknown> }) => void) | null = null;

    const h = createPickerHarness({
      html,
      hash: "#bootstrap=boot_r16_3",
      useFakeTimeouts: true,
      fetchImpl: async (url, init) => {
        if (url === "/api/launcher/bootstrap") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              sessionBearer: "bearer_r16_3",
              expiresAt: Date.now() + 600_000,
            }),
          };
        }
        if (url === "/api/launcher/active") {
          return { ok: true, status: 200, json: async () => ({ active: false }) };
        }
        if (url === "/api/launcher/consents") {
          return { ok: true, status: 200, json: async () => ({ consents: [] }) };
        }
        if (url === "/api/launcher/preview") {
          const parsed = JSON.parse(String(init?.body ?? "{}")) as { pin?: string };
          expect(parsed.pin).toBe("pin_B");
          return {
            ok: true,
            status: 200,
            json: async () => ({
              previewId: "prev_for_pin_B",
              totalEvents: 5,
              redactionCount: 0,
              redactionCategories: [],
              samples: [],
            }),
          };
        }
        if (url === "/api/launcher/sessions") {
          sessionsCallIndex += 1;
          if (sessionsCallIndex === 1) {
            // Initial bootstrap load pins pin_A
            return {
              ok: true,
              status: 200,
              json: async () => ({
                snapshotId: "snap-init",
                focus: "pin:pin_A",
                ambiguous: false,
                sessions: [makeSession("pin_A")],
              }),
            };
          }
          if (sessionsCallIndex === 2) {
            // Older overlapping refresh (will resolve SECOND with stale pin_A)
            olderSignal = init?.signal ?? undefined;
            return await new Promise((resolve) => {
              resolveOlderSessions = resolve;
            });
          }
          if (sessionsCallIndex === 3) {
            // Newer overlapping refresh (will resolve FIRST with rotated pin_B)
            newerSignal = init?.signal ?? undefined;
            return await new Promise((resolve) => {
              resolveNewerSessions = resolve;
            });
          }
          return { ok: true, status: 200, json: async () => ({ snapshotId: "snap-extra", sessions: [] }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    for (let i = 0; i < 20 && sessionsCallIndex < 1; i += 1) {
      await new Promise((r) => setTimeout(r, 5));
    }
    expect(h.api.getState().authState).toBe("ready");
    expect(h.api.getState().pinnedSessionObj?.pin).toBe("pin_A");
    expect(h.api.getState().currentSnapshotId).toBe("snap-init");

    // 1. Start older periodic fetchSessions (call #2)
    const olderPromise = h.api.fetchSessions();
    for (let i = 0; i < 20 && !resolveOlderSessions; i += 1) {
      await new Promise((r) => setTimeout(r, 5));
    }
    expect(olderSignal).toBeDefined();
    expect(olderSignal!.aborted).toBe(false);

    // 2. Manual refresh starts newer fetchSessions (call #3) -> supersedes & aborts call #2
    const newerPromise = h.api.fetchSessions();
    for (let i = 0; i < 20 && !resolveNewerSessions; i += 1) {
      await new Promise((r) => setTimeout(r, 5));
    }
    expect(olderSignal!.aborted).toBe(true);
    expect(newerSignal!.aborted).toBe(false);
    expect(await olderPromise).toBe(false);

    // 3. Newer response resolves FIRST carrying rotated pin_B and snap-B
    resolveNewerSessions!({
      ok: true,
      status: 200,
      json: async () => ({
        snapshotId: "snap-B",
        focus: "pin:pin_B",
        ambiguous: false,
        sessions: [makeSession("pin_B")],
      }),
    });
    expect(await newerPromise).toBe(true);
    expect(h.api.getState().pinnedSessionObj?.pin).toBe("pin_B");
    expect(h.api.getState().currentSnapshotId).toBe("snap-B");

    // 4. Obtain history preview for pin_B
    await h.api.requestHistoryPreview();
    expect(h.api.getState().approvedPreviewId).toBe("prev_for_pin_B");
    expect(h.api.getState().previewData).not.toBeNull();

    // 5. Older response finally resolves SECOND carrying stale pin_A and snap-A -> MUST be ignored!
    resolveOlderSessions!({
      ok: true,
      status: 200,
      json: async () => ({
        snapshotId: "snap-A",
        focus: "pin:pin_A",
        ambiguous: false,
        sessions: [makeSession("pin_A")],
      }),
    });
    await new Promise((r) => setTimeout(r, 15));

    expect(h.api.getState().authState).toBe("ready");
    expect(h.api.getState().pinnedSessionObj?.pin).toBe("pin_B");
    expect(h.api.getState().currentSnapshotId).toBe("snap-B");
    expect(h.api.getState().approvedPreviewId).toBe("prev_for_pin_B");
    expect(h.api.getState().previewData).not.toBeNull();
    expect(h.getEl("banner").textContent).toBe("");
  });

  test("Astra R17-1 / R19-2: valid empty goal_update ('') clears previous visible goal & Open Graph description across polling and resync without blocking advancement", async () => {
    // Project real events via SharedStreamSession:
    //   seq 1: non-empty goal_update ("Ship release v2")
    //   seq 2: clearing empty goal_update ("")
    //   seq 3: chat message ("Visible after empty goal")
    //   seq 4: chat message ("Second page chat")
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat", attachmentPolicy: "summary_only" },
    });
    const guest = session.knock({ guestName: "EmptyGoalGuest" });
    const now = Date.now();
    session.ingest({ id: "g_initial", ts: now, kind: "goal_update", goal: "Ship release v2" });
    session.ingest({ id: "g_empty", ts: now + 1, kind: "goal_update", goal: "" });
    session.ingest({
      id: "m_after_empty",
      ts: now + 2,
      kind: "message",
      role: "assistant",
      text: "Visible after empty goal",
    });
    session.ingest({
      id: "m_next_page",
      ts: now + 3,
      kind: "message",
      role: "assistant",
      text: "Second page chat",
    });

    const page0Events = session.getRecentEventsForGuest(guest.guestId, {
      afterSeq: 0,
      limit: 1,
      direction: "forward",
    });
    const page1Events = session.getRecentEventsForGuest(guest.guestId, {
      afterSeq: 1,
      limit: 2,
      direction: "forward",
    });
    const page2Events = session.getRecentEventsForGuest(guest.guestId, {
      afterSeq: 3,
      limit: 10,
      direction: "forward",
    });
    const allResyncEvents = session.getRecentEventsForGuest(guest.guestId, {
      afterSeq: 0,
      limit: 10,
      direction: "forward",
    });
    expect(page0Events.map((e) => e.kind)).toEqual(["goal_update"]);
    expect((page0Events[0]!.payload as { goal: string }).goal).toBe("Ship release v2");
    expect(page1Events.map((e) => e.kind)).toEqual(["goal_update", "chat"]);
    expect((page1Events[0]!.payload as { goal: string }).goal).toBe("");
    expect(page2Events.map((e) => e.kind)).toEqual(["chat"]);
    expect(session.getHostPreviewStatus().currentGoal).toBe("");

    // Part A: Start with visible non-empty goal, then poll the empty goal_update + following chat pages.
    // Both #g-goal and og:description MUST clear cleanly and polling MUST advance past the empty goal page.
    let statusGoal: string = "Ship release v2";
    let statusLatestSeq = 1;
    const pollRequestedCursors: number[] = [];
    const hPoll = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              currentGoal: statusGoal,
              latestSeq: statusLatestSeq,
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 1,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          const m = /afterSeq=(\d+)/.exec(url);
          const afterSeq = m ? Number(m[1]) : 0;
          pollRequestedCursors.push(afterSeq);
          if (afterSeq === 0) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: page0Events,
                nextCursor: 1,
                hasMore: false,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          if (afterSeq === 1) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: page1Events,
                nextCursor: 3,
                hasMore: true,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          if (afterSeq === 3) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: page2Events,
                nextCursor: 4,
                hasMore: false,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: [],
              nextCursor: afterSeq,
              hasMore: false,
              disclosureLevel: "activity_plus_chat",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 1,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
            }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    // Direct schema checks: empty string goal passes; missing/non-string goal still fails
    expect(hPoll.api.isValidWireEventPayload(page1Events[0])).toBe(true);
    expect(hPoll.api.isValidStreamEventsPage({ events: page1Events, nextCursor: 3 }, 1)).toBe(true);
    expect(
      hPoll.api.isValidWireEventPayload({
        id: "g_bad",
        seq: 1,
        ts: now,
        kind: "goal_update",
        payload: { goal: 123 },
      }),
    ).toBe(false);
    expect(
      hPoll.api.isValidWireEventPayload({
        id: "g_missing",
        seq: 1,
        ts: now,
        kind: "goal_update",
        payload: {},
      }),
    ).toBe(false);

    hPoll.api.setGuestAuth("g_empty_poll", "tok_empty_poll");
    hPoll.api.setDisclosureLevel("activity_plus_chat");
    hPoll.api.setSseErrored(true);

    // Step 1: Load initial non-empty goal via status + poll and verify BOTH header and Open Graph description
    await hPoll.api.refreshStatus();
    await hPoll.api.pollIncrementalEvents();
    expect(hPoll.api.getState().maxSeenSeq).toBe(1);
    expect(hPoll.getEl("g-goal").innerHTML).toContain("Ship release v2");
    expect(hPoll.getMeta("og:description")).toBe("Ship release v2");

    // Step 2: Poll page with clearing empty goal_update (seq 2) + chat (seq 3) -> clears header & OG immediately
    statusGoal = "";
    statusLatestSeq = 4;
    await hPoll.api.pollIncrementalEvents();
    expect(hPoll.api.getState().maxSeenSeq).toBe(3);
    expect(hPoll.getEl("g-goal").innerHTML).toContain("セッションを待機中");
    expect(hPoll.getEl("g-goal").innerHTML).not.toContain("Ship release v2");
    expect(hPoll.getMeta("og:description")).toBe("Read-only live agent session");
    expect(hPoll.getEl("g-feed").innerHTML).toContain("Visible after empty goal");

    // Step 3: Refresh status and poll next page -> cleared goal & OG stay cleared, second page renders
    await hPoll.api.refreshStatus();
    expect(hPoll.getEl("g-goal").innerHTML).toContain("セッションを待機中");
    expect(hPoll.getEl("g-goal").innerHTML).not.toContain("Ship release v2");
    expect(hPoll.getMeta("og:description")).toBe("Read-only live agent session");

    await hPoll.api.pollIncrementalEvents();
    expect(pollRequestedCursors).toEqual([0, 1, 3]);
    expect(hPoll.api.getState().maxSeenSeq).toBe(4);
    expect(hPoll.getEl("g-goal").innerHTML).toContain("セッションを待機中");
    expect(hPoll.getEl("g-goal").innerHTML).not.toContain("Ship release v2");
    expect(hPoll.getMeta("og:description")).toBe("Read-only live agent session");
    expect(hPoll.getEl("g-feed").innerHTML).toContain("Visible after empty goal");
    expect(hPoll.getEl("g-feed").innerHTML).toContain("Second page chat");

    // Part A2: Even if only the older non-empty goal is in received (clearing event evicted/not fetched yet),
    // a newer status confirming currentGoal: "" MUST clear both #g-goal and og:description.
    const hStatusClear = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              currentGoal: "",
              latestSeq: 2,
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 1,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });
    hStatusClear.api.setGuestAuth("g_status_clear", "tok_status_clear");
    hStatusClear.api.setDisclosureLevel("activity_plus_chat");
    hStatusClear.api.applyStatusSnapshot(
      {
        state: "active",
        currentGoal: "Ship release v2",
        latestSeq: 1,
        disclosure: { level: "activity_plus_chat", includeRawStdout: false },
        disclosureRevision: 1,
        allowedGuestViews: ["all", "chat_only", "activity_only"],
        activeFiles: [],
      },
      { fromResync: false },
    );
    expect(hStatusClear.getEl("g-goal").innerHTML).toContain("Ship release v2");
    expect(hStatusClear.getMeta("og:description")).toBe("Ship release v2");

    await hStatusClear.api.refreshStatus();
    expect(hStatusClear.getEl("g-goal").innerHTML).toContain("セッションを待機中");
    expect(hStatusClear.getEl("g-goal").innerHTML).not.toContain("Ship release v2");
    expect(hStatusClear.getMeta("og:description")).toBe("Read-only live agent session");

    // Part B: Disclosure resync starts with visible non-empty goal, then rebuilds over history containing
    // BOTH the older non-empty goal (seq 1) and the newer empty goal (seq 2). Both header & OG MUST clear!
    const hResync = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              currentGoal: "",
              latestSeq: 4,
              disclosure: { level: "chat_only", includeRawStdout: false },
              disclosureRevision: 2,
              allowedGuestViews: ["chat_only"],
              activeFiles: [],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          const m = /afterSeq=(\d+)/.exec(url);
          const afterSeq = m ? Number(m[1]) : 0;
          if (afterSeq === 0) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: allResyncEvents,
                nextCursor: 4,
                hasMore: false,
                disclosureLevel: "chat_only",
                disclosure: { level: "chat_only", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: ["chat_only"],
              }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: [],
              nextCursor: afterSeq,
              hasMore: false,
              disclosureLevel: "chat_only",
              disclosure: { level: "chat_only", includeRawStdout: false },
              disclosureRevision: 2,
              allowedGuestViews: ["chat_only"],
            }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    hResync.api.setGuestAuth("g_empty_resync", "tok_empty_resync");
    hResync.api.setDisclosureLevel("activity_plus_chat");
    hResync.api.applyStatusSnapshot(
      {
        state: "active",
        currentGoal: "Ship release v2",
        latestSeq: 1,
        disclosure: { level: "activity_plus_chat", includeRawStdout: false },
        disclosureRevision: 1,
        allowedGuestViews: ["all", "chat_only", "activity_only"],
        activeFiles: [],
      },
      { fromResync: false },
    );
    expect(hResync.getEl("g-goal").innerHTML).toContain("Ship release v2");
    expect(hResync.getMeta("og:description")).toBe("Ship release v2");

    await hResync.api.resyncAfterDisclosureChange();
    expect(hResync.api.getState().disclosureResyncPending).toBe(false);
    expect(hResync.api.getState().maxSeenSeq).toBe(4);
    expect(hResync.getEl("g-feed").innerHTML).toContain("Visible after empty goal");
    expect(hResync.getEl("g-goal").innerHTML).toContain("セッションを待機中");
    expect(hResync.getEl("g-goal").innerHTML).not.toContain("Ship release v2");
    expect(hResync.getMeta("og:description")).toBe("Read-only live agent session");
  });

  test("Astra R17-2: unclassified 403 immediately stops the viewer (not LIVE) while /api/info is still pending/stalled, and refines cleanly to expired when /api/info responds", async () => {
    // Part A: Unclassified 403 on poll immediately marks viewer STOPPED (closes SSE & timers) before /api/info resolves,
    // and then refines cleanly to EXPIRED once /api/info responds with { state: "expired" }.
    let resolveInfo!: (res: unknown) => void;
    let infoCalls = 0;
    let infoSignal: AbortSignal | undefined;

    const h = createGuestHarness({
      fetchImpl: async (url, init) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 1,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url === "/api/info") {
          infoCalls += 1;
          infoSignal = init?.signal ?? undefined;
          return await new Promise((resolve) => {
            resolveInfo = resolve;
          });
        }
        if (url.startsWith("/api/stream/events") && url.includes("waitMs=")) {
          return {
            ok: false,
            status: 403,
            json: async () => ({ error: "Approved guest token required" }),
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events: [],
            nextCursor: 0,
            disclosureLevel: "activity_plus_chat",
            disclosure: { level: "activity_plus_chat", includeRawStdout: false },
            disclosureRevision: 1,
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      },
    });

    h.api.setGuestAuth("g_r17_imm", "tok_r17_imm");
    h.api.enterLive();
    await new Promise((r) => setTimeout(r, 15));
    expect(h.api.getState().streamState).toBe("active");
    expect(h.getEl("g-status-text").textContent).toBe("LIVE");
    expect(h.createdEventSources.length).toBeGreaterThanOrEqual(1);
    const liveEs = h.createdEventSources[h.createdEventSources.length - 1]!;
    expect(liveEs.closed).toBe(false);

    h.api.setSseErrored(true);
    const pollInterval = h.scheduledIntervals.find((iv) => iv.ms === 1000 && !iv.cleared);
    expect(pollInterval).toBeDefined();
    pollInterval!.fn();

    for (let i = 0; i < 20 && infoCalls < 1; i += 1) {
      await new Promise((r) => setTimeout(r, 5));
    }
    expect(infoCalls).toBe(1);
    expect(infoSignal).toBeDefined();
    expect(infoSignal!.aborted).toBe(false);

    // CRITICAL: BEFORE /api/info resolves or times out, viewer is ALREADY stopped (not LIVE) AND pollInFlight is ALREADY false
    expect(h.api.getState().pollInFlight).toBe(false);
    expect(h.api.getState().streamState).toBe("stopped");
    expect(h.getEl("g-status-text").textContent).toBe("STOPPED");
    expect(h.getEl("g-dot").className).toBe("dot stopped");
    expect(h.getEl("g-status-pill").className).toBe("status-pill stopped");
    expect(h.getEl("btn-copy-agent").disabled).toBe(true);
    expect(h.getEl("g-wait").textContent).toBe("切断されました");
    expect(h.api.getState().fallbackPollTimer).toBeNull();
    expect(liveEs.closed).toBe(true);
    expect(h.scheduledIntervals.filter((iv) => !iv.cleared)).toHaveLength(0);

    // Now /api/info responds within the timeout with { state: "expired" } -> refines cleanly to EXPIRED
    const esCountBeforeInfo = h.createdEventSources.length;
    resolveInfo({
      ok: true,
      status: 200,
      json: async () => ({ state: "expired", remainingMs: 0 }),
    });
    await new Promise((r) => setTimeout(r, 15));

    expect(h.api.getState().streamState).toBe("expired");
    expect(h.getEl("g-status-text").textContent).toBe("EXPIRED");
    expect(h.getEl("g-wait").textContent).toBe("共有期限が終了しました");
    expect(h.api.getState().pollInFlight).toBe(false);
    expect(h.createdEventSources.length).toBe(esCountBeforeInfo);
    expect(h.scheduledIntervals.filter((iv) => !iv.cleared)).toHaveLength(0);

    // Part B: Unclassified 403 from refreshStatus() while an unrelated long-poll is in flight and /api/info stalls
    // immediately stops the viewer AND aborts the in-flight long-poll (releasing pollInFlight) before /api/info settles.
    let statusCallCount = 0;
    let resolveInfoB!: (res: unknown) => void;
    let infoCallsB = 0;
    let longPollSignal: AbortSignal | undefined;

    const hB = createGuestHarness({
      fetchImpl: async (url, init) => {
        if (url === "/api/stream/status") {
          statusCallCount += 1;
          if (statusCallCount === 1) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          return {
            ok: false,
            status: 403,
            json: async () => ({ error: "Approved guest token required" }),
          };
        }
        if (url === "/api/info") {
          infoCallsB += 1;
          return await new Promise((resolve) => {
            resolveInfoB = resolve;
          });
        }
        if (url.startsWith("/api/stream/events") && url.includes("waitMs=")) {
          longPollSignal = init?.signal ?? undefined;
          return await new Promise(() => {});
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events: [],
            nextCursor: 0,
            disclosureLevel: "activity_plus_chat",
            disclosure: { level: "activity_plus_chat", includeRawStdout: false },
            disclosureRevision: 1,
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      },
    });

    hB.api.setGuestAuth("g_r17_stat", "tok_r17_stat");
    hB.api.enterLive();
    await new Promise((r) => setTimeout(r, 15));
    hB.api.setSseErrored(true);

    const pollPromiseB = hB.api.pollIncrementalEvents({ waitMs: 20000 });
    for (let i = 0; i < 20 && !longPollSignal; i += 1) {
      await new Promise((r) => setTimeout(r, 5));
    }
    expect(hB.api.getState().pollInFlight).toBe(true);
    expect(longPollSignal!.aborted).toBe(false);

    const statusPromiseB = hB.api.refreshStatus();
    for (let i = 0; i < 20 && infoCallsB < 1; i += 1) {
      await new Promise((r) => setTimeout(r, 5));
    }
    await pollPromiseB;

    // Before /api/info resolves: viewer is ALREADY stopped, SSE closed, and unrelated poll aborted + released
    expect(infoCallsB).toBe(1);
    expect(hB.api.getState().streamState).toBe("stopped");
    expect(hB.getEl("g-status-text").textContent).toBe("STOPPED");
    expect(longPollSignal!.aborted).toBe(true);
    expect(hB.api.getState().pollInFlight).toBe(false);
    expect(hB.createdEventSources[hB.createdEventSources.length - 1]!.closed).toBe(true);

    // Resolving /api/info with expired still refines cleanly
    resolveInfoB({
      ok: true,
      status: 200,
      json: async () => ({ state: "expired", remainingMs: 0 }),
    });
    await statusPromiseB;
    expect(hB.api.getState().streamState).toBe("expired");
    expect(hB.getEl("g-status-text").textContent).toBe("EXPIRED");
    expect(hB.getEl("g-wait").textContent).toBe("共有期限が終了しました");
  });

  test("Astra R18-1: unclassified 403 during pollIncrementalEvents releases pollInFlight immediately while /api/info is held open and still refines state when /api/info settles", async () => {
    let resolveInfo!: (res: unknown) => void;
    let infoCalls = 0;
    let infoSignal: AbortSignal | undefined;

    const h = createGuestHarness({
      fetchImpl: async (url, init) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 1,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url === "/api/info") {
          infoCalls += 1;
          infoSignal = init?.signal ?? undefined;
          return await new Promise((resolve) => {
            resolveInfo = resolve;
          });
        }
        if (url.startsWith("/api/stream/events") && url.includes("waitMs=")) {
          return {
            ok: false,
            status: 403,
            json: async () => ({ error: "Approved guest token required" }),
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events: [],
            nextCursor: 0,
            disclosureLevel: "activity_plus_chat",
            disclosure: { level: "activity_plus_chat", includeRawStdout: false },
            disclosureRevision: 1,
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      },
    });

    h.api.setGuestAuth("g_r18_poll", "tok_r18_poll");
    h.api.enterLive();
    await new Promise((r) => setTimeout(r, 15));
    h.api.setSseErrored(true);
    h.scheduledTimeouts.length = 0;

    // Awaiting pollIncrementalEvents MUST settle immediately even while /api/info is held open
    await h.api.pollIncrementalEvents({ waitMs: 20000 });

    expect(infoCalls).toBe(1);
    expect(infoSignal).toBeDefined();
    expect(infoSignal!.aborted).toBe(false);
    expect(h.api.getState().pollInFlight).toBe(false);
    expect(h.api.getState().streamState).toBe("stopped");
    expect(h.getEl("g-status-text").textContent).toBe("STOPPED");
    expect(h.getEl("g-wait").textContent).toBe("切断されました");
    expect(h.scheduledTimeouts.filter((t) => t.ms === 30000 && !t.cleared)).toHaveLength(0);
    expect(h.scheduledTimeouts.filter((t) => t.ms === 10000 && !t.cleared)).toHaveLength(1);

    // Resolving /api/info later still refines STOPPED -> EXPIRED and cleans up its 10s timer
    resolveInfo({
      ok: true,
      status: 200,
      json: async () => ({ state: "expired", remainingMs: 0 }),
    });
    await new Promise((r) => setTimeout(r, 15));

    expect(h.api.getState().streamState).toBe("expired");
    expect(h.getEl("g-status-text").textContent).toBe("EXPIRED");
    expect(h.getEl("g-wait").textContent).toBe("共有期限が終了しました");
    expect(h.api.getState().pollInFlight).toBe(false);
    expect(h.scheduledTimeouts.filter((t) => (t.ms === 10000 || t.ms === 30000) && !t.cleared)).toHaveLength(0);
  });

  test("Astra R18-2: empty-string projected fields (speaker.name '', attachment.name '', toolName '', filePath '', subagent ids/title '') never stall guest polling or disclosure resync", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat", attachmentPolicy: "summary_only" },
    });
    const guest = session.knock({ guestName: "EmptyFieldGuest" });
    const now = Date.now();

    // Project real events with empty strings wherever fail-closed projection allows them,
    // and verify blank path fields (attachment.name '', filePath '', touchedFiles ['']) fail closed.
    const goalIngest = session.ingest({ id: "r18_g_empty", ts: now, kind: "goal_update", goal: "" });
    expect(goalIngest.status).toBe("emitted");
    const chatIngest = session.ingest({
      id: "r18_chat_empty_speaker",
      ts: now + 1,
      kind: "message",
      role: "assistant",
      speaker: { kind: "agent", name: "" },
      text: "Hello from empty-name agent",
      attachments: [
        {
          id: "raw_att_empty",
          name: "",
          mimeType: "",
          kind: "file",
          summary: "",
        },
      ],
    });
    expect(chatIngest.status).toBe("emitted");
    const actIngest = session.ingest({
      id: "r18_act_empty",
      ts: now + 2,
      kind: "tool_call",
      toolName: "",
      summary: "",
    });
    expect(actIngest.status).toBe("emitted");
    const fcBlankIngest = session.ingest({
      id: "r18_fc_empty",
      ts: now + 3,
      kind: "file_change",
      filePath: "",
      changeType: "modify",
    });
    expect(fcBlankIngest.status).toBe("dropped");
    const subBlankPathIngest = session.ingest({
      id: "r18_sub_blank_path",
      ts: now + 4,
      kind: "subagent_event",
      parentEventId: "",
      childId: "",
      title: "",
      status: "done",
      touchedFiles: [""],
    });
    expect(subBlankPathIngest.status).toBe("dropped");
    const subIngest = session.ingest({
      id: "r18_sub_empty",
      ts: now + 4,
      kind: "subagent_event",
      parentEventId: "",
      childId: "",
      title: "",
      status: "done",
      touchedFiles: [],
    });
    expect(subIngest.status).toBe("emitted");
    const chatPage2Ingest = session.ingest({
      id: "r18_chat_page2",
      ts: now + 5,
      kind: "message",
      role: "assistant",
      speaker: { kind: "agent", name: "Helper" },
      text: "Second page after empty fields",
    });
    expect(chatPage2Ingest.status).toBe("emitted");

    const projectedPage1 = session.getRecentEventsForGuest(guest.guestId, {
      afterSeq: 0,
      limit: 4,
      direction: "forward",
    });
    const projectedPage2 = session.getRecentEventsForGuest(guest.guestId, {
      afterSeq: 4,
      limit: 10,
      direction: "forward",
    });

    expect(projectedPage1.map((e) => e.kind)).toEqual([
      "goal_update",
      "chat",
      "activity",
      "subagent_summary",
    ]);
    expect((projectedPage1[1]!.payload as { speaker: { name: string }; attachments?: Array<{ name: string; mimeType: string }> }).speaker.name).toBe("");
    // Blank attachment.name is dropped fail-closed by RedactionPipeline
    expect((projectedPage1[1]!.payload as { attachments?: Array<{ name: string; mimeType: string }> }).attachments).toBeUndefined();
    expect((projectedPage1[2]!.payload as { toolName: string }).toolName).toBe("");
    expect((projectedPage1[3]!.payload as { parentEventId: string; childId: string; title: string }).parentEventId).toBe("");
    expect((projectedPage1[3]!.payload as { childId: string }).childId).toBe("");
    expect((projectedPage1[3]!.payload as { title: string }).title).toBe("");
    expect(projectedPage2.map((e) => e.kind)).toEqual(["chat"]);

    // Construct the full 5-kind wire page: keep the real projected events and also verify
    // guest wire validation/polling handles wire-level empty attachment.name and filePath "".
    const page1Events = [
      projectedPage1[0]!,
      {
        ...projectedPage1[1]!,
        payload: {
          ...(projectedPage1[1]!.payload as Record<string, unknown>),
          attachments: [
            {
              id: "wire_att_empty",
              name: "",
              mimeType: "application/octet-stream",
              kind: "file" as const,
              summary: "",
              shared: false,
            },
          ],
        },
      },
      projectedPage1[2]!,
      {
        id: "r18_fc_empty_wire",
        seq: 4,
        ts: now + 3,
        kind: "file_change" as const,
        payload: {
          filePath: "",
          changeType: "modify" as const,
          suppressedFields: [],
        },
        redactions: { count: 0, categories: [] },
      },
      {
        ...projectedPage1[3]!,
        seq: 5,
      },
    ];
    const page2Events = [
      {
        ...projectedPage2[0]!,
        seq: 6,
      },
    ];

    const pollRequestedCursors: number[] = [];
    const hPoll = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              currentGoal: "",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 1,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          const m = /afterSeq=(\d+)/.exec(url);
          const afterSeq = m ? Number(m[1]) : 0;
          pollRequestedCursors.push(afterSeq);
          if (afterSeq === 0) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: page1Events,
                nextCursor: 5,
                hasMore: true,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          if (afterSeq === 5) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: page2Events,
                nextCursor: 6,
                hasMore: false,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: [],
              nextCursor: afterSeq,
              hasMore: false,
              disclosureLevel: "activity_plus_chat",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 1,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
            }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    // Every real SharedStreamSession projected event MUST pass validation
    for (const ev of page1Events) {
      expect(hPoll.api.isValidWireEventPayload(ev), `valid:${ev.kind}`).toBe(true);
    }
    expect(hPoll.api.isValidStreamEventsPage({ events: page1Events, nextCursor: 5 }, 0)).toBe(true);

    // Non-string types and invalid enums MUST still be rejected
    expect(
      hPoll.api.isValidWireEventPayload({
        id: "bad_speaker_name_type",
        seq: 1,
        ts: now,
        kind: "chat",
        payload: { role: "assistant", speaker: { kind: "agent", name: null }, text: "x" },
      }),
    ).toBe(false);
    expect(
      hPoll.api.isValidWireEventPayload({
        id: "bad_speaker_kind",
        seq: 1,
        ts: now,
        kind: "chat",
        payload: { role: "assistant", speaker: { kind: "invalid", name: "" }, text: "x" },
      }),
    ).toBe(false);
    expect(
      hPoll.api.isValidWireAttachment({
        id: "att_1",
        name: 123,
        mimeType: "application/octet-stream",
        kind: "file",
        shared: false,
      }),
    ).toBe(false);
    expect(
      hPoll.api.isValidWireEventPayload({
        id: "bad_tool_name_type",
        seq: 1,
        ts: now,
        kind: "activity",
        payload: { toolName: undefined, summary: "", suppressedFields: [] },
      }),
    ).toBe(false);
    expect(
      hPoll.api.isValidWireEventPayload({
        id: "bad_file_path_type",
        seq: 1,
        ts: now,
        kind: "file_change",
        payload: { filePath: null, changeType: "modify", suppressedFields: [] },
      }),
    ).toBe(false);
    expect(
      hPoll.api.isValidWireEventPayload({
        id: "bad_sub_title_type",
        seq: 1,
        ts: now,
        kind: "subagent_summary",
        payload: {
          parentEventId: "",
          childId: "",
          title: 42,
          status: "done",
          touchedFiles: [],
          logsHidden: true,
        },
      }),
    ).toBe(false);

    // Part A: Guest polling advances cleanly across page 1 (all empty-string fields) and page 2
    hPoll.api.setGuestAuth("g_r18_empty", "tok_r18_empty");
    hPoll.api.setDisclosureLevel("activity_plus_chat");
    hPoll.api.setSseErrored(true);

    await hPoll.api.pollIncrementalEvents();
    expect(hPoll.api.getState().maxSeenSeq).toBe(5);
    expect(hPoll.getEl("g-feed").innerHTML).toContain("Hello from empty-name agent");
    expect(hPoll.getEl("g-feed").innerHTML).toContain("Assistant");

    await hPoll.api.pollIncrementalEvents();
    expect(pollRequestedCursors).toEqual([0, 5]);
    expect(hPoll.api.getState().maxSeenSeq).toBe(6);
    expect(hPoll.getEl("g-feed").innerHTML).toContain("Hello from empty-name agent");
    expect(hPoll.getEl("g-feed").innerHTML).toContain("Second page after empty fields");

    // Part B: Disclosure resync rebuilds cleanly over the empty-string projected page
    const hResync = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              currentGoal: "",
              latestSeq: 5,
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 2,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          const m = /afterSeq=(\d+)/.exec(url);
          const afterSeq = m ? Number(m[1]) : 0;
          if (afterSeq === 0) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: page1Events,
                nextCursor: 5,
                hasMore: false,
                disclosureLevel: "activity_plus_chat",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: [],
              nextCursor: afterSeq,
              hasMore: false,
              disclosureLevel: "activity_plus_chat",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 2,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
            }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    hResync.api.setGuestAuth("g_r18_resync", "tok_r18_resync");
    hResync.api.setDisclosureLevel("activity_plus_chat");

    await hResync.api.resyncAfterDisclosureChange();
    expect(hResync.api.getState().disclosureResyncPending).toBe(false);
    expect(hResync.api.getState().maxSeenSeq).toBe(5);
    expect(hResync.getEl("g-feed").innerHTML).toContain("Hello from empty-name agent");
  });

  test("Astra R19-1: cached bind fails closed with 409 incomplete_bind_scan when original match rolled out of tail and another candidate is unreadable", async () => {
    tmpRoot = mkdtempSync(join(tmpdir(), "peekfeed-cached-bind-incomplete-"));
    const workspaceDir = join(tmpRoot, "workspace");
    mkdirSync(workspaceDir, { recursive: true, mode: 0o755 });
    writeFileSync(join(workspaceDir, "README.md"), "# synthetic\n");

    const claudeDir = join(tmpRoot, "claude-projects");
    const claudeRec = (uuid: string, text: string) => ({
      type: "assistant",
      uuid,
      cwd: workspaceDir,
      timestamp: new Date().toISOString(),
      message: { role: "assistant", content: [{ type: "text", text }] },
    });
    const writeJsonl = (filePath: string, mtimeMs: number, ...records: unknown[]) => {
      mkdirSync(dirname(filePath), { recursive: true });
      writeFileSync(filePath, records.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
      const t = new Date(mtimeMs);
      utimesSync(filePath, t, t);
      return filePath;
    };
    const s1 = writeJsonl(
      join(claudeDir, "proj", "bind-1.jsonl"),
      Date.now(),
      claudeRec("a1", "Session 1"),
    );
    const s2 = writeJsonl(
      join(claudeDir, "proj", "bind-2.jsonl"),
      Date.now() - 4_000,
      claudeRec("b1", "Session 2"),
    );

    // Track fds opened for s2 so we can inject a deterministic read I/O error on s2
    // AFTER s1's original bind execution has rolled out of the 64KB scan tail, while
    // s2's file path and (dev, ino) remain completely intact for verifyBindCandidateIdentity.
    let failReadOnS2 = false;
    const s2Fds = new Set<number>();
    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      renderHtml: renderLauncherPickerHtml,
      disableControlFile: true,
      consentConfigDir: join(tmpRoot, "consents"),
      bindTtlMs: 30_000,
      bindScanFsOps: {
        openSync: (path, flags) => {
          const fd = openSync(path, flags);
          if (String(path) === s2) s2Fds.add(fd);
          return fd;
        },
        readSync: (fd, buffer, offset, length, position) => {
          if (failReadOnS2 && s2Fds.has(fd)) {
            throw new Error("EIO: synthetic unreadable candidate");
          }
          return readSync(fd, buffer, offset, length, position);
        },
        fstatSync: (fd) => fstatSync(fd),
        closeSync: (fd) => {
          s2Fds.delete(fd);
          closeSync(fd);
        },
      },
      discoverOptions: {
        claudeProjectsDir: claudeDir,
        codexSessionsDir: join(tmpRoot, "empty-codex"),
        antigravityBrainDir: join(tmpRoot, "empty-ag"),
        includeDefaultAgentDirs: false,
      },
    });
    activeLauncher = launcher;
    const addr = await launcher.start();

    const bootRes = await fetch(`${addr.localUrl}/api/launcher/bootstrap`, {
      method: "POST",
      headers: {
        Origin: addr.localUrl,
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ bootstrap: addr.bootstrapToken }),
    });
    expect(bootRes.status).toBe(200);
    const boot = (await bootRes.json()) as { sessionBearer: string };
    const getHeaders = {
      Origin: addr.localUrl,
      "Sec-Fetch-Site": "same-origin",
      Authorization: `Bearer ${boot.sessionBearer}`,
    };
    const postHeaders = {
      ...getHeaders,
      "Content-Type": "application/json",
    };

    // Populate ambiguous snapshot containing both s1 and s2
    const sessionsRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
    expect(sessionsRes.status).toBe(200);
    const sessionsBody = (await sessionsRes.json()) as { ambiguous: boolean; sessions: unknown[] };
    expect(sessionsBody.ambiguous).toBe(true);
    expect(sessionsBody.sessions.length).toBe(2);

    // Issue bind nonce
    const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({}),
    });
    expect(bindRes.status).toBe(200);
    const bind = (await bindRes.json()) as { nonce: string; command: string };

    // Execute bind command in s1 -> poll #1 matches and caches record.matched
    appendFileSync(
      s1,
      JSON.stringify({
        type: "assistant",
        uuid: "u-bind-call",
        cwd: workspaceDir,
        timestamp: new Date().toISOString(),
        message: {
          role: "assistant",
          content: [{ type: "tool_use", id: "call-r19-1", name: "Bash", input: { command: bind.command } }],
        },
      }) +
        "\n" +
        JSON.stringify({
          type: "user",
          uuid: "u-bind-res",
          cwd: workspaceDir,
          timestamp: new Date().toISOString(),
          message: {
            role: "user",
            content: [{ type: "tool_result", tool_use_id: "call-r19-1", content: bind.nonce }],
          },
        }) +
        "\n",
    );

    const match1 = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
      headers: getHeaders,
    });
    expect(match1.status).toBe(200);
    expect(await match1.json()).toMatchObject({ status: "matched", matched: true });

    // Append >64KB to s1 so the original execution rolls out of the scanned tail (no current tail match),
    // and make s2 fail tail reads (incomplete read while s2's (dev, ino) stays intact).
    appendFileSync(s1, JSON.stringify(claudeRec("pad-rollout", "z".repeat(70 * 1024))) + "\n");
    failReadOnS2 = true;

    const match2 = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
      headers: getHeaders,
    });
    expect(match2.status).toBe(409);
    expect(await match2.json()).toMatchObject({ error: "incomplete_bind_scan" });

    // Nonce must also be evicted after failing closed
    const match3 = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
      headers: getHeaders,
    });
    expect(match3.status).toBe(404);
  });

  test("Astra R19-3: older in-flight fetchConsents response cannot overwrite confirmed grant or revocation state", async () => {
    const dirA = "/synthetic/antigravity/brain-a";
    const initialConsent = { id: "c-1", agent: "antigravity", path: dirA, grantedAt: 1000 };
    const initialSuggestion = { agent: "antigravity", path: dirA, reason: "detected" };

    let consentsCalls = 0;
    let resolveStaleGrantRead!: (v: unknown) => void;
    let staleGrantSignal: AbortSignal | undefined;
    let resolveStaleRevokeRead!: (v: unknown) => void;
    let staleRevokeSignal: AbortSignal | undefined;

    const html = renderLauncherPickerHtml({
      workspaceName: "synthetic-ws",
      tunnelAvailable: true,
    });
    const h = createPickerHarness({
      html,
      hash: "#bootstrap=boot_r19_3",
      fetchImpl: async (url, init) => {
        if (url === "/api/launcher/bootstrap") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              sessionBearer: "bearer_r19_3",
              expiresAt: Date.now() + 600_000,
            }),
          };
        }
        if (url === "/api/launcher/active") {
          return { ok: true, status: 200, json: async () => ({ active: false, share: null, pendingKnocks: [] }) };
        }
        if (url === "/api/launcher/sessions") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ snapshotId: "snap-1", focus: "none", ambiguous: false, sessions: [] }),
          };
        }
        if (url === "/api/launcher/consents" && init?.method === "POST") {
          return { ok: true, status: 200, json: async () => ({ ok: true, consent: initialConsent }) };
        }
        if (url === "/api/launcher/consents/c-1" && init?.method === "DELETE") {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url === "/api/launcher/consents") {
          consentsCalls += 1;
          if (consentsCalls === 1) {
            // Boot read: no consents yet, one suggestion
            return {
              ok: true,
              status: 200,
              json: async () => ({ consents: [], suggestions: [initialSuggestion] }),
            };
          }
          if (consentsCalls === 2) {
            // Stale pre-grant refresh: deliberately ignores AbortSignal and resolves LATE with pre-grant state
            staleGrantSignal = init?.signal ?? undefined;
            return await new Promise((resolve) => {
              resolveStaleGrantRead = resolve;
            });
          }
          if (consentsCalls === 3) {
            // Post-grant reload: confirmed grant in consents, suggestions now empty
            return {
              ok: true,
              status: 200,
              json: async () => ({ consents: [initialConsent], suggestions: [] }),
            };
          }
          if (consentsCalls === 4) {
            // Stale pre-revoke refresh: deliberately ignores AbortSignal and resolves LATE with pre-revoke state
            staleRevokeSignal = init?.signal ?? undefined;
            return await new Promise((resolve) => {
              resolveStaleRevokeRead = resolve;
            });
          }
          // Call #5: Post-revoke reload: consents empty again, suggestion restored
          return {
            ok: true,
            status: 200,
            json: async () => ({ consents: [], suggestions: [initialSuggestion] }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 20));
    expect(consentsCalls).toBe(1);
    expect(h.api.getState().consentsList).toEqual([]);
    expect(h.api.getState().consentSuggestions).toEqual([initialSuggestion]);

    // --- Part A: Pre-grant fetchConsents (#2) resolves AFTER post-grant fetchConsents (#3) ---
    const staleGrantPromise = h.api.fetchConsents();
    await new Promise((r) => setTimeout(r, 10));
    expect(consentsCalls).toBe(2);
    expect(staleGrantSignal?.aborted).toBe(false);

    await h.api.grantConsent(dirA);
    expect(consentsCalls).toBe(3);
    expect(staleGrantSignal?.aborted).toBe(true);
    expect(await staleGrantPromise).toBe(false);
    expect(h.api.getState().consentsList).toEqual([initialConsent]);
    expect(h.api.getState().consentSuggestions).toEqual([]);
    expect(h.getEl("consents-list").children.length).toBe(1);
    expect(h.getEl("consents-list").children[0]!.children[0]!.textContent).toBe(dirA);

    // Now resolve the older pre-grant response with stale empty consents & old suggestion -> MUST be ignored!
    resolveStaleGrantRead({
      ok: true,
      status: 200,
      json: async () => ({ consents: [], suggestions: [initialSuggestion] }),
    });
    await new Promise((r) => setTimeout(r, 15));

    expect(h.api.getState().consentsList).toEqual([initialConsent]);
    expect(h.api.getState().consentSuggestions).toEqual([]);
    expect(h.getEl("consents-list").children.length).toBe(1);
    expect(h.getEl("consents-list").children[0]!.children[0]!.textContent).toBe(dirA);
    expect(h.getEl("consent-suggestions").children.length).toBe(0);

    // --- Part B: Pre-revoke fetchConsents (#4) resolves AFTER post-revoke fetchConsents (#5) ---
    const staleRevokePromise = h.api.fetchConsents();
    await new Promise((r) => setTimeout(r, 10));
    expect(consentsCalls).toBe(4);
    expect(staleRevokeSignal?.aborted).toBe(false);

    await h.api.revokeConsent("c-1");
    expect(consentsCalls).toBe(5);
    expect(staleRevokeSignal?.aborted).toBe(true);
    expect(await staleRevokePromise).toBe(false);
    expect(h.api.getState().consentsList).toEqual([]);
    expect(h.api.getState().consentSuggestions).toEqual([initialSuggestion]);

    // Now resolve the older pre-revoke response carrying the revoked consent -> MUST be ignored!
    resolveStaleRevokeRead({
      ok: true,
      status: 200,
      json: async () => ({ consents: [initialConsent], suggestions: [] }),
    });
    await new Promise((r) => setTimeout(r, 15));

    expect(h.api.getState().consentsList).toEqual([]);
    expect(h.api.getState().consentSuggestions).toEqual([initialSuggestion]);
    expect(h.getEl("consents-list").children.length).toBe(0);
    expect(h.getEl("consent-suggestions").children.length).toBe(1);
    expect(h.getEl("consent-suggestions").children[0]!.children[0]!.textContent).toBe(dirA);
  });

  test("Astra R20-1: terminal 403/410 with stalled error body immediately exits LIVE and releases poll/status state, refines on body, and bounds hangs/teardown", async () => {
    // Part A: pollIncrementalEvents receives 403 whose headers resolve immediately while res.json() stalls
    let resolvePollBodyA!: (val: unknown) => void;
    let infoCallsA = 0;
    const hA = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 1,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url === "/api/info") {
          infoCallsA += 1;
          return { ok: true, status: 200, json: async () => ({ state: "stopped", remainingMs: 0 }) };
        }
        if (url.startsWith("/api/stream/events") && url.includes("waitMs=")) {
          return {
            ok: false,
            status: 403,
            json: () =>
              new Promise((resolve) => {
                resolvePollBodyA = resolve;
              }),
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events: [],
            nextCursor: 0,
            disclosureLevel: "activity_plus_chat",
            disclosure: { level: "activity_plus_chat", includeRawStdout: false },
            disclosureRevision: 1,
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      },
    });

    hA.api.setGuestAuth("g_r20_1a", "tok_r20_1a");
    hA.api.enterLive();
    await new Promise((r) => setTimeout(r, 15));
    expect(hA.api.getState().streamState).toBe("active");
    expect(hA.getEl("g-status-text").textContent).toBe("LIVE");
    const liveEsA = hA.createdEventSources[hA.createdEventSources.length - 1]!;
    expect(liveEsA.closed).toBe(false);

    hA.api.setSseErrored(true);
    hA.scheduledTimeouts.length = 0;

    // Awaiting pollIncrementalEvents MUST settle immediately while res.json() is still stalled
    await hA.api.pollIncrementalEvents({ waitMs: 20000 });

    expect(hA.api.getState().pollInFlight).toBe(false);
    expect(hA.api.getState().streamState).toBe("stopped");
    expect(hA.getEl("g-status-text").textContent).toBe("STOPPED");
    expect(hA.getEl("g-wait").textContent).toBe("切断されました");
    expect(liveEsA.closed).toBe(true);
    expect(hA.scheduledIntervals.filter((iv) => !iv.cleared)).toHaveLength(0);
    expect(hA.scheduledTimeouts.filter((t) => t.ms === 30000 && !t.cleared)).toHaveLength(0);
    expect(hA.scheduledTimeouts.filter((t) => t.ms === 10000 && !t.cleared)).toHaveLength(1);
    expect(infoCallsA).toBe(0);

    // Once the stalled 403 error body resolves with STREAM_EXPIRED, state refines cleanly to EXPIRED
    resolvePollBodyA({ code: "STREAM_EXPIRED", reason: "stream_expired" });
    await new Promise((r) => setTimeout(r, 15));

    expect(hA.api.getState().streamState).toBe("expired");
    expect(hA.getEl("g-status-text").textContent).toBe("EXPIRED");
    expect(hA.getEl("g-wait").textContent).toBe("共有期限が終了しました");
    expect(hA.scheduledTimeouts.filter((t) => (t.ms === 10000 || t.ms === 30000) && !t.cleared)).toHaveLength(0);
    expect(infoCallsA).toBe(0);

    // Part B: pollIncrementalEvents 403 body hangs past the 10s refinement deadline -> bounded, aborted, stays STOPPED
    let resolvePollBodyB!: (val: unknown) => void;
    let pollSignalB: AbortSignal | undefined;
    let infoCallsB = 0;
    const hB = createGuestHarness({
      fetchImpl: async (url, init) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              disclosureRevision: 1,
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url === "/api/info") {
          infoCallsB += 1;
          return { ok: true, status: 200, json: async () => ({ state: "expired", remainingMs: 0 }) };
        }
        if (url.startsWith("/api/stream/events") && url.includes("waitMs=")) {
          pollSignalB = init?.signal ?? undefined;
          return {
            ok: false,
            status: 403,
            json: () =>
              new Promise((resolve) => {
                resolvePollBodyB = resolve;
              }),
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events: [],
            nextCursor: 0,
            disclosureLevel: "activity_plus_chat",
            disclosure: { level: "activity_plus_chat", includeRawStdout: false },
            disclosureRevision: 1,
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      },
    });

    hB.api.setGuestAuth("g_r20_1b", "tok_r20_1b");
    hB.api.enterLive();
    await new Promise((r) => setTimeout(r, 15));
    hB.api.setSseErrored(true);
    hB.scheduledTimeouts.length = 0;

    await hB.api.pollIncrementalEvents({ waitMs: 20000 });
    expect(hB.api.getState().pollInFlight).toBe(false);
    expect(hB.api.getState().streamState).toBe("stopped");
    expect(pollSignalB?.aborted).toBe(false);
    const refineTimersB = hB.scheduledTimeouts.filter((t) => t.ms === 10000 && !t.cleared);
    expect(refineTimersB).toHaveLength(1);

    // Fire the 10s refinement timeout while body is still stalled
    refineTimersB[0]!.cleared = true;
    refineTimersB[0]!.fn();
    await new Promise((r) => setTimeout(r, 15));

    expect(pollSignalB?.aborted).toBe(true);
    expect(infoCallsB).toBe(0);
    expect(hB.api.getState().streamState).toBe("stopped");
    expect(hB.scheduledTimeouts.filter((t) => !t.cleared)).toHaveLength(0);

    // Late body resolution after timeout MUST be ignored
    resolvePollBodyB({ code: "STREAM_EXPIRED", reason: "stream_expired" });
    await new Promise((r) => setTimeout(r, 15));
    expect(hB.api.getState().streamState).toBe("stopped");
    expect(hB.getEl("g-status-text").textContent).toBe("STOPPED");

    // Part C: refreshStatus receives 403 whose headers resolve immediately while res.json() stalls
    let statusCallsC = 0;
    let resolveStatusBodyC!: (val: unknown) => void;
    let longPollSignalC: AbortSignal | undefined;
    const hC = createGuestHarness({
      fetchImpl: async (url, init) => {
        if (url === "/api/stream/status") {
          statusCallsC += 1;
          if (statusCallsC === 1) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          return {
            ok: false,
            status: 403,
            json: () =>
              new Promise((resolve) => {
                resolveStatusBodyC = resolve;
              }),
          };
        }
        if (url.startsWith("/api/stream/events") && url.includes("waitMs=")) {
          longPollSignalC = init?.signal ?? undefined;
          return await new Promise(() => {});
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events: [],
            nextCursor: 0,
            disclosureLevel: "activity_plus_chat",
            disclosure: { level: "activity_plus_chat", includeRawStdout: false },
            disclosureRevision: 1,
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      },
    });

    hC.api.setGuestAuth("g_r20_1c", "tok_r20_1c");
    hC.api.enterLive();
    await new Promise((r) => setTimeout(r, 15));
    hC.api.setSseErrored(true);

    const pollPromiseC = hC.api.pollIncrementalEvents({ waitMs: 20000 });
    for (let i = 0; i < 20 && !longPollSignalC; i += 1) {
      await new Promise((r) => setTimeout(r, 5));
    }
    expect(hC.api.getState().pollInFlight).toBe(true);
    hC.scheduledTimeouts.length = 0;

    const statusPromiseC = hC.api.refreshStatus();
    await pollPromiseC;
    await new Promise((r) => setTimeout(r, 10));

    // BEFORE status res.json() resolves: viewer is ALREADY stopped, statusRefreshInFlight & pollInFlight are released
    expect(hC.api.getState().streamState).toBe("stopped");
    expect(hC.getEl("g-status-text").textContent).toBe("STOPPED");
    expect(hC.api.getState().statusRefreshInFlight).toBe(false);
    expect(hC.api.getState().pollInFlight).toBe(false);
    expect(longPollSignalC?.aborted).toBe(true);
    expect(hC.createdEventSources[hC.createdEventSources.length - 1]!.closed).toBe(true);
    expect(hC.scheduledTimeouts.filter((t) => t.ms === 10000 && !t.cleared)).toHaveLength(1);

    // Resolving the stalled status error body refines STOPPED -> EXPIRED
    resolveStatusBodyC({ code: "STREAM_EXPIRED", reason: "stream_expired" });
    await statusPromiseC;
    expect(hC.api.getState().streamState).toBe("expired");
    expect(hC.getEl("g-status-text").textContent).toBe("EXPIRED");
    expect(hC.getEl("g-wait").textContent).toBe("共有期限が終了しました");
    expect(hC.scheduledTimeouts.filter((t) => !t.cleared)).toHaveLength(0);

    // Part D: pagehide teardown while refreshStatus 403 body is stalled aborts body & ignores late resolution
    let statusCallsD = 0;
    let statusSignalD: AbortSignal | undefined;
    let resolveStatusBodyD!: (val: unknown) => void;
    const hD = createGuestHarness({
      fetchImpl: async (url, init) => {
        if (url === "/api/stream/status") {
          statusCallsD += 1;
          if (statusCallsD === 1) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_plus_chat", includeRawStdout: false },
                disclosureRevision: 1,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          statusSignalD = init?.signal ?? undefined;
          return {
            ok: false,
            status: 403,
            json: () =>
              new Promise((resolve) => {
                resolveStatusBodyD = resolve;
              }),
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events: [],
            nextCursor: 0,
            disclosureLevel: "activity_plus_chat",
            disclosure: { level: "activity_plus_chat", includeRawStdout: false },
            disclosureRevision: 1,
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      },
    });

    hD.api.setGuestAuth("g_r20_1d", "tok_r20_1d");
    hD.api.enterLive();
    await new Promise((r) => setTimeout(r, 15));
    hD.scheduledTimeouts.length = 0;

    const statusPromiseD = hD.api.refreshStatus();
    await new Promise((r) => setTimeout(r, 10));
    expect(hD.api.getState().streamState).toBe("stopped");
    expect(statusSignalD?.aborted).toBe(false);

    hD.dispatchWinEvent("pagehide");
    await statusPromiseD;
    expect(statusSignalD?.aborted).toBe(true);
    expect(hD.scheduledTimeouts.filter((t) => !t.cleared)).toHaveLength(0);

    resolveStatusBodyD({ code: "STREAM_EXPIRED", reason: "stream_expired" });
    await new Promise((r) => setTimeout(r, 15));
    expect(hD.api.getState().streamState).toBe("stopped");
    expect(hD.getEl("g-status-text").textContent).toBe("STOPPED");
  });

  test("Astra R20-2: superseded fetchConsents and fetchSessions awaiting a non-rotating bearer refresh after 401 never force reauth (including without AbortController)", async () => {
    for (const disableAbortController of [false, true]) {
      for (const target of ["consents", "sessions"] as const) {
        let targetCalls = 0;
        let resolveStaleRead!: (res: unknown) => void;
        let resolveRefresh!: (res: unknown) => void;
        let refreshCalls = 0;

        const freshConsent = { id: "c-fresh", agent: "antigravity", path: "/synthetic/fresh-dir", grantedAt: 2000 };
        const freshSession = {
          id: "sess-fresh",
          pin: "pin-fresh",
          agent: "claude",
          title: "Fresh Session",
          matchesWorkspace: true,
        };

        const html = renderLauncherPickerHtml({
          workspaceName: "synthetic-ws",
          tunnelAvailable: true,
        });
        const h = createPickerHarness({
          html,
          hash: `#bootstrap=boot_r20_2_${target}_${disableAbortController}`,
          disableAbortController,
          fetchImpl: async (url) => {
            if (url === "/api/launcher/bootstrap") {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  sessionBearer: "bearer_r20_2_initial",
                  expiresAt: Date.now() + 600_000,
                }),
              };
            }
            if (url === "/api/launcher/refresh") {
              refreshCalls += 1;
              return await new Promise((resolve) => {
                resolveRefresh = resolve;
              });
            }
            if (url === "/api/launcher/active") {
              return { ok: true, status: 200, json: async () => ({ active: false, share: null, pendingKnocks: [] }) };
            }
            if (url === "/api/launcher/consents") {
              if (target === "consents") {
                targetCalls += 1;
                if (targetCalls === 1) {
                  return { ok: true, status: 200, json: async () => ({ consents: [], suggestions: [] }) };
                }
                if (targetCalls === 2) {
                  return await new Promise((resolve) => {
                    resolveStaleRead = resolve;
                  });
                }
                return { ok: true, status: 200, json: async () => ({ consents: [freshConsent], suggestions: [] }) };
              }
              return { ok: true, status: 200, json: async () => ({ consents: [], suggestions: [] }) };
            }
            if (url === "/api/launcher/sessions") {
              if (target === "sessions") {
                targetCalls += 1;
                if (targetCalls === 1) {
                  return {
                    ok: true,
                    status: 200,
                    json: async () => ({ snapshotId: "snap-init", focus: "none", ambiguous: false, sessions: [] }),
                  };
                }
                if (targetCalls === 2) {
                  return await new Promise((resolve) => {
                    resolveStaleRead = resolve;
                  });
                }
                return {
                  ok: true,
                  status: 200,
                  json: async () => ({
                    snapshotId: "snap-fresh",
                    focus: "single",
                    ambiguous: false,
                    sessions: [freshSession],
                  }),
                };
              }
              return {
                ok: true,
                status: 200,
                json: async () => ({ snapshotId: "snap-1", focus: "none", ambiguous: false, sessions: [] }),
              };
            }
            return { ok: false, status: 404, json: async () => ({}) };
          },
        });

        await new Promise((r) => setTimeout(r, 20));
        expect(h.api.getState().authState).toBe("ready");
        expect(targetCalls).toBe(1);

        // Start read #2 (will receive 401 while bearer refresh is active)
        const stalePromise = target === "consents" ? h.api.fetchConsents() : h.api.fetchSessions();
        await new Promise((r) => setTimeout(r, 10));
        expect(targetCalls).toBe(2);

        // Start an in-flight bearer refresh that will NOT rotate the bearer (503)
        h.api.setBearerExpiresAt(Date.now() + 10_000);
        const refreshPromise = h.api.maybeRefreshBearer();
        await new Promise((r) => setTimeout(r, 10));
        expect(refreshCalls).toBe(1);

        // Resolve stale read #2 with 401 -> authenticatedFetch awaits bearerRefreshPromise
        resolveStaleRead({ ok: false, status: 401, json: async () => ({ error: "unauthorized" }) });
        await new Promise((r) => setTimeout(r, 10));
        expect(h.api.getState().authState).toBe("ready");

        // Supersede read #2 with a fresh read #3 BEFORE the bearer refresh finishes
        const freshPromise = target === "consents" ? h.api.fetchConsents() : h.api.fetchSessions();
        await new Promise((r) => setTimeout(r, 10));

        // Finish bearer refresh with 503 (non-rotating: bearerGeneration and sessionBearer unchanged)
        resolveRefresh({ ok: false, status: 503, json: async () => ({ error: "temporary_unavailable" }) });
        await refreshPromise;

        const [staleOk, freshOk] = await Promise.all([stalePromise, freshPromise]);
        expect(staleOk).toBe(false);
        expect(freshOk).toBe(true);

        // CRITICAL: Superseded read #2 MUST NOT call enterReauthState()
        expect(h.api.getState().authState).toBe("ready");
        expect(h.api.getState().sessionBearer).toBe("bearer_r20_2_initial");
        expect(targetCalls).toBe(3);
        if (target === "consents") {
          expect(h.api.getState().consentsList).toEqual([freshConsent]);
        } else {
          expect(h.api.getState().currentSnapshotId).toBe("snap-fresh");
          expect(h.api.getState().pinnedSessionKey).toBe("pin-fresh");
        }
      }
    }
  });

  test("Astra R20-3: confirmed grantConsent and revokeConsent update consentsList and rendered DOM even when follow-up fetchConsents GET fails or times out", async () => {
    const dirA = "/synthetic/antigravity/brain-a";
    const dirB = "/synthetic/antigravity/brain-b";
    const consentA = { id: "c-a", agent: "antigravity", path: dirA, grantedAt: 1000 };
    const consentB = { id: "c-b", agent: "antigravity", path: dirB, grantedAt: 2000 };
    const suggestionA = { agent: "antigravity", path: dirA, reason: "detected" };

    // Part A: grantConsent succeeds (201) followed by failed 500 fetchConsents() GET
    let consentsGetsA = 0;
    const html = renderLauncherPickerHtml({
      workspaceName: "synthetic-ws",
      tunnelAvailable: true,
    });
    const hGrant = createPickerHarness({
      html,
      hash: "#bootstrap=boot_r20_3_grant",
      fetchImpl: async (url, init) => {
        if (url === "/api/launcher/bootstrap") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ sessionBearer: "bearer_r20_3_a", expiresAt: Date.now() + 600_000 }),
          };
        }
        if (url === "/api/launcher/active") {
          return { ok: true, status: 200, json: async () => ({ active: false, share: null, pendingKnocks: [] }) };
        }
        if (url === "/api/launcher/sessions") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ snapshotId: "snap-1", focus: "none", ambiguous: false, sessions: [] }),
          };
        }
        if (url === "/api/launcher/consents" && init?.method === "POST") {
          return { ok: true, status: 201, json: async () => ({ consent: consentA }) };
        }
        if (url === "/api/launcher/consents") {
          consentsGetsA += 1;
          if (consentsGetsA === 1) {
            return {
              ok: true,
              status: 200,
              json: async () => ({ consents: [consentB], suggestions: [suggestionA] }),
            };
          }
          // Follow-up GET fails with 500
          return { ok: false, status: 500, json: async () => ({ error: "internal_error" }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 20));
    expect(hGrant.api.getState().consentsList).toEqual([consentB]);
    expect(hGrant.api.getState().consentSuggestions).toEqual([suggestionA]);
    expect(hGrant.getEl("consents-list").children.length).toBe(1);
    expect(hGrant.getEl("consent-suggestions").children.length).toBe(1);

    await hGrant.api.grantConsent(dirA);
    expect(consentsGetsA).toBe(2);
    expect(hGrant.api.getState().consentsList).toEqual([consentB, consentA]);
    expect(hGrant.api.getState().consentSuggestions).toEqual([]);
    expect(hGrant.getEl("consents-list").children.length).toBe(2);
    expect(hGrant.getEl("consents-list").children[0]!.children[0]!.textContent).toBe(dirB);
    expect(hGrant.getEl("consents-list").children[1]!.children[0]!.textContent).toBe(dirA);
    expect(hGrant.getEl("consents-list").children[1]!.children[1]!.getAttribute("data-revoke-consent")).toBe("c-a");
    expect(hGrant.getEl("consents-list").children[1]!.children[1]!.disabled).toBe(false);
    expect(hGrant.getEl("consent-suggestions").children.length).toBe(0);

    // Part B: revokeConsent succeeds (200) followed by timed-out fetchConsents() GET
    let consentsGetsB = 0;
    const hRevoke = createPickerHarness({
      html,
      hash: "#bootstrap=boot_r20_3_revoke",
      useFakeTimeouts: true,
      fetchImpl: async (url, init) => {
        if (url === "/api/launcher/bootstrap") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ sessionBearer: "bearer_r20_3_b", expiresAt: Date.now() + 600_000 }),
          };
        }
        if (url === "/api/launcher/active") {
          return { ok: true, status: 200, json: async () => ({ active: false, share: null, pendingKnocks: [] }) };
        }
        if (url === "/api/launcher/sessions") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ snapshotId: "snap-1", focus: "none", ambiguous: false, sessions: [] }),
          };
        }
        if (url === "/api/launcher/consents/c-a" && init?.method === "DELETE") {
          return { ok: true, status: 200, json: async () => ({ revoked: true, id: "c-a" }) };
        }
        if (url === "/api/launcher/consents") {
          consentsGetsB += 1;
          if (consentsGetsB === 1) {
            return { ok: true, status: 200, json: async () => ({ consents: [consentA, consentB], suggestions: [] }) };
          }
          // Follow-up GET stalls indefinitely until timeout
          return await new Promise(() => {});
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 20));
    expect(hRevoke.api.getState().consentsList).toEqual([consentA, consentB]);
    expect(hRevoke.getEl("consents-list").children.length).toBe(2);

    const revokePromise = hRevoke.api.revokeConsent("c-a");
    for (let i = 0; i < 20 && consentsGetsB < 2; i += 1) {
      await new Promise((r) => setTimeout(r, 5));
    }
    expect(consentsGetsB).toBe(2);

    // Even BEFORE the stalled GET times out, local state & DOM already dropped c-a
    expect(hRevoke.api.getState().consentsList).toEqual([consentB]);
    expect(hRevoke.getEl("consents-list").children.length).toBe(1);
    expect(hRevoke.getEl("consents-list").children[0]!.children[0]!.textContent).toBe(dirB);

    // Trigger the 8s launcher read timeout so fetchConsents() returns false
    const timeoutEntries = Array.from(hRevoke.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 8000);
    expect(timeoutEntries.length).toBeGreaterThanOrEqual(1);
    for (const [id, entry] of timeoutEntries) {
      hRevoke.timeoutCallbacks.delete(id);
      entry.fn();
    }
    await revokePromise;

    expect(hRevoke.api.getState().consentsList).toEqual([consentB]);
    expect(hRevoke.getEl("consents-list").children.length).toBe(1);
    expect(hRevoke.getEl("consents-list").children[0]!.children[0]!.textContent).toBe(dirB);
    expect(hRevoke.getEl("consents-list").children[0]!.children[1]!.getAttribute("data-revoke-consent")).toBe("c-b");
    expect(hRevoke.getEl("consents-list").children[0]!.children[1]!.disabled).toBe(false);
  });

  test("Astra R20-4: pollNonceBind distinguishes 409 incomplete_bind_scan, ambiguous_bind_nonce/ambiguous_bind, consent_revoked, and malformed/timed-out 409 bodies while stopping polling", async () => {
    const html = renderLauncherPickerHtml({
      workspaceName: "synthetic-ws",
      tunnelAvailable: true,
    });

    type CaseSpec = {
      name: string;
      jsonImpl: () => Promise<unknown>;
      triggerTimeout?: boolean;
    };

    const cases: CaseSpec[] = [
      {
        name: "incomplete_bind_scan",
        jsonImpl: async () => ({ error: "incomplete_bind_scan" }),
      },
      {
        name: "ambiguous_bind_nonce",
        jsonImpl: async () => ({ error: "ambiguous_bind_nonce" }),
      },
      {
        name: "ambiguous_bind",
        jsonImpl: async () => ({ error: "ambiguous_bind" }),
      },
      {
        name: "consent_revoked",
        jsonImpl: async () => ({ error: "consent_revoked" }),
      },
      {
        name: "malformed_json",
        jsonImpl: async () => {
          throw new SyntaxError("Unexpected token < in JSON");
        },
      },
      {
        name: "stalled_409_body_timeout",
        jsonImpl: () => new Promise(() => {}),
        triggerTimeout: true,
      },
    ];

    const messages = new Map<string, string>();

    for (const c of cases) {
      let pollCalls = 0;
      let bodyReadStarted = false;
      const h = createPickerHarness({
        html,
        hash: `#bootstrap=boot_r20_4_${c.name}`,
        useFakeTimeouts: true,
        fetchImpl: async (url, init) => {
          if (url === "/api/launcher/bootstrap") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ sessionBearer: `bearer_${c.name}`, expiresAt: Date.now() + 600_000 }),
            };
          }
          if (url === "/api/launcher/active") {
            return { ok: true, status: 200, json: async () => ({ active: false, share: null, pendingKnocks: [] }) };
          }
          if (url === "/api/launcher/consents") {
            return { ok: true, status: 200, json: async () => ({ consents: [], suggestions: [] }) };
          }
          if (url === "/api/launcher/sessions") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                snapshotId: "snap-ambig",
                focus: "ambiguous",
                ambiguous: true,
                ambiguousPins: ["pin_1", "pin_2"],
                sessions: [
                  { id: "s1", pin: "pin_1", agent: "claude", title: "S1", matchesWorkspace: true },
                  { id: "s2", pin: "pin_2", agent: "claude", title: "S2", matchesWorkspace: true },
                ],
              }),
            };
          }
          if (url === "/api/launcher/bind" && init?.method === "POST") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                nonce: `pf-bind-${c.name}`,
                command: `echo pf-bind-${c.name}`,
                expiresAt: Date.now() + 60_000,
              }),
            };
          }
          if (url === `/api/launcher/bind/pf-bind-${c.name}`) {
            pollCalls += 1;
            return {
              ok: false,
              status: 409,
              json: () => {
                bodyReadStarted = true;
                return c.jsonImpl();
              },
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      await new Promise((r) => setTimeout(r, 20));
      h.getEl("btn-nonce-bind").click();
      await new Promise((r) => setTimeout(r, 20));
      expect(h.api.getState().activeNonce).toBe(`pf-bind-${c.name}`);

      // Clear the scheduled 1500ms timer and invoke pollNonceBind directly
      for (const [id, entry] of Array.from(h.timeoutCallbacks.entries())) {
        if (entry.ms === 1500) h.timeoutCallbacks.delete(id);
      }

      const pollPromise = h.api.pollNonceBind();
      if (c.triggerTimeout) {
        for (let i = 0; i < 20 && !bodyReadStarted; i += 1) {
          await new Promise((r) => setTimeout(r, 5));
        }
        expect(bodyReadStarted).toBe(true);
        const pollTimeoutEntries = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 5000);
        expect(pollTimeoutEntries).toHaveLength(1);
        const [tid, entry] = pollTimeoutEntries[0]!;
        h.timeoutCallbacks.delete(tid);
        entry.fn();
      }
      await pollPromise;

      expect(pollCalls).toBe(1);
      // Polling MUST be completely stopped in every 409 case
      expect(h.api.getState().activeNonce).toBeNull();
      expect(h.api.getState().noncePollTimer).toBeNull();
      expect(h.api.getState().noncePollInFlightGen).toBeNull();
      expect(Array.from(h.timeoutCallbacks.values()).filter((t) => t.ms === 1500)).toHaveLength(0);

      const statusText = h.api.getState().nonceStatusText;
      expect(statusText.length).toBeGreaterThan(0);
      expect(h.getEl("nonce-status-text").textContent).toBe(statusText);
      messages.set(c.name, statusText);
    }

    // Verify distinct, accurate user-facing messages
    const incompleteMsg = messages.get("incomplete_bind_scan")!;
    const ambiguousNonceMsg = messages.get("ambiguous_bind_nonce")!;
    const ambiguousMsg = messages.get("ambiguous_bind")!;
    const revokedMsg = messages.get("consent_revoked")!;
    const malformedMsg = messages.get("malformed_json")!;
    const timedOutMsg = messages.get("stalled_409_body_timeout")!;

    expect(ambiguousNonceMsg).toContain("複数セッションで一致");
    expect(ambiguousMsg).toBe(ambiguousNonceMsg);

    expect(incompleteMsg).not.toContain("複数セッションで一致");
    expect(revokedMsg).not.toContain("複数セッションで一致");
    expect(malformedMsg).not.toContain("複数セッションで一致");
    expect(timedOutMsg).toBe(malformedMsg);

    // All four categories are mutually distinct
    expect(new Set([incompleteMsg, ambiguousNonceMsg, revokedMsg, malformedMsg]).size).toBe(4);
  });

  test("Astra R21-2: bind retry after snapshot expiry refreshes to a usable pin and picker refreshes stale local cache before starting share", async () => {
    tmpRoot = mkdtempSync(join(tmpdir(), "peekfeed-bind-expired-pin-"));
    const workspaceDir = join(tmpRoot, "workspace");
    mkdirSync(workspaceDir, { recursive: true, mode: 0o755 });
    writeFileSync(join(workspaceDir, "README.md"), "# synthetic\n");

    const claudeDir = join(tmpRoot, "claude-projects");
    const claudeRec = (uuid: string, text: string) => ({
      type: "assistant",
      uuid,
      cwd: workspaceDir,
      timestamp: new Date().toISOString(),
      message: { role: "assistant", content: [{ type: "text", text }] },
    });
    const writeJsonl = (filePath: string, mtimeMs: number, ...records: unknown[]) => {
      mkdirSync(dirname(filePath), { recursive: true });
      writeFileSync(filePath, records.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
      const t = new Date(mtimeMs);
      utimesSync(filePath, t, t);
      return filePath;
    };
    const now = Date.now();
    const s1 = writeJsonl(join(claudeDir, "proj", "exp-1.jsonl"), now, claudeRec("e1", "Session One"));
    writeJsonl(join(claudeDir, "proj", "exp-2.jsonl"), now - 4_000, claudeRec("e2", "Session Two"));

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      renderHtml: renderLauncherPickerHtml,
      disableControlFile: true,
      consentConfigDir: join(tmpRoot, "consents"),
      pinTtlMs: 220,
      bindTtlMs: 30_000,
      discoverOptions: {
        claudeProjectsDir: claudeDir,
        codexSessionsDir: join(tmpRoot, "empty-codex"),
        antigravityBrainDir: join(tmpRoot, "empty-ag"),
        includeDefaultAgentDirs: false,
      },
    });
    activeLauncher = launcher;
    const addr = await launcher.start();
    const html = await (await fetch(`${addr.localUrl}/`)).text();

    let sessionsFetchCount = 0;
    let firstSnapshotId = "";
    let oldPin1 = "";
    let identityHash1 = "";
    let bindPollAttempts = 0;
    let poll1Status = 0;
    let poll2Status = 0;
    let poll2Body: {
      pin?: string;
      identityHash?: string;
      snapshotId?: string;
      pinRefreshed?: boolean;
    } | null = null;
    let startStatus = 0;
    let startSentPin = "";
    let bearerHeader = "";
    let issuedNonce = "";
    let issuedCommand = "";
    const stalledPoll1Body = new Promise<unknown>(() => {});

    const h = createPickerHarness({
      html,
      hash: `#bootstrap=${encodeURIComponent(addr.bootstrapToken)}`,
      useFakeTimeouts: true,
      fetchImpl: async (url, init) => {
        const hdrs: Record<string, string> = {
          Origin: addr.localUrl,
          "Sec-Fetch-Site": "same-origin",
          ...((init?.headers as Record<string, string>) ?? {}),
        };
        if (hdrs.Authorization) bearerHeader = hdrs.Authorization;
        if (url === "/api/launcher/start" && typeof init?.body === "string") {
          const parsed = JSON.parse(init.body) as { target?: { pin?: string } };
          startSentPin = parsed.target?.pin ?? "";
        }
        const res = await fetch(`${addr.localUrl}${url}`, {
          method: init?.method ?? "GET",
          headers: hdrs,
          body: init?.body,
        });
        const realBody = await res.json();
        if (url === "/api/launcher/sessions" && res.ok) {
          sessionsFetchCount += 1;
          if (sessionsFetchCount === 1) {
            const snap = realBody as {
              snapshotId: string;
              sessions: Array<{ pin: string; identityHash: string; title: string }>;
            };
            firstSnapshotId = snap.snapshotId;
            const first = snap.sessions.find((s) => s.title.includes("Session One")) ?? snap.sessions[0]!;
            oldPin1 = first.pin;
            identityHash1 = first.identityHash;
          }
        }
        if (url === "/api/launcher/bind" && res.ok) {
          issuedNonce = String((realBody as { nonce: string }).nonce);
          issuedCommand = String((realBody as { command: string }).command);
        }
        if (url.startsWith("/api/launcher/bind/")) {
          bindPollAttempts += 1;
          if (bindPollAttempts === 1) {
            poll1Status = res.status;
            // Simulate lost first 200 response so server caches record.matched with oldPin1 while picker times out.
            return {
              ok: res.ok,
              status: res.status,
              json: () => stalledPoll1Body,
            };
          }
          poll2Status = res.status;
          poll2Body = realBody as typeof poll2Body;
        }
        if (url === "/api/launcher/start") {
          startStatus = res.status;
        }
        return {
          ok: res.ok,
          status: res.status,
          json: async () => realBody,
        };
      },
    });

    await new Promise((r) => setTimeout(r, 40));
    expect(h.api.getState().authState).toBe("ready");
    expect(sessionsFetchCount).toBe(1);
    expect(oldPin1.length).toBeGreaterThan(0);

    // Start bind while snapshot S1 is still valid
    h.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 30));
    expect(issuedNonce).toMatch(/^pf-bind-/);

    // Execute bind command in s1 and run poll #1 (matches on server, response lost on client)
    appendFileSync(
      s1,
      JSON.stringify({
        type: "assistant",
        uuid: "u-exp-bind-call",
        cwd: workspaceDir,
        timestamp: new Date().toISOString(),
        message: {
          role: "assistant",
          content: [{ type: "tool_use", id: "call-exp-1", name: "Bash", input: { command: issuedCommand } }],
        },
      }) +
        "\n" +
        JSON.stringify({
          type: "user",
          uuid: "u-exp-bind-res",
          cwd: workspaceDir,
          timestamp: new Date().toISOString(),
          message: {
            role: "user",
            content: [{ type: "tool_result", tool_use_id: "call-exp-1", content: issuedNonce }],
          },
        }) +
        "\n",
    );

    const poll1Timers = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 1500);
    expect(poll1Timers).toHaveLength(1);
    h.timeoutCallbacks.delete(poll1Timers[0]![0]);
    poll1Timers[0]![1].fn();
    await new Promise((r) => setTimeout(r, 30));
    expect(bindPollAttempts).toBe(1);
    expect(poll1Status).toBe(200);

    // Abort stalled poll #1 via its 5000ms deadline timer -> schedules 1500ms retry
    const deadlineTimers = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 5000);
    expect(deadlineTimers).toHaveLength(1);
    h.timeoutCallbacks.delete(deadlineTimers[0]![0]);
    deadlineTimers[0]![1].fn();
    await new Promise((r) => setTimeout(r, 20));

    // Wait past pinTtlMs so snapshot S1 is now expired while bind nonce (30s) is still active.
    // Confirm oldPin1 is genuinely rejected with 409 stale_selection by /api/launcher/start.
    await new Promise((r) => setTimeout(r, 260));
    const staleStartRes = await fetch(`${addr.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: {
        Origin: addr.localUrl,
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        Authorization: bearerHeader,
      },
      body: JSON.stringify({
        clientRequestId: "00000000-0000-4000-8000-000000000212",
        target: { kind: "discovered", pin: oldPin1 },
        online: false,
        level: "activity_plus_chat",
        admissionMode: "manual",
        ttl: "1h",
        shareAll: false,
      }),
    });
    expect(staleStartRes.status).toBe(409);
    expect(await staleStartRes.json()).toMatchObject({ error: "stale_selection" });

    // Confirm picker cache still holds the expired pin before retry
    expect(h.api.getState().currentSessions.some((s: { pin?: string }) => s.pin === oldPin1)).toBe(true);

    // Trigger poll #2 retry: server must resolve to a fresh accepted pin and picker MUST refresh sessions
    const poll2Timers = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 1500);
    expect(poll2Timers).toHaveLength(1);
    h.timeoutCallbacks.delete(poll2Timers[0]![0]);
    poll2Timers[0]![1].fn();
    await new Promise((r) => setTimeout(r, 80));

    expect(bindPollAttempts).toBe(2);
    expect(poll2Status).toBe(200);
    expect(poll2Body?.pinRefreshed).toBe(true);
    expect(poll2Body?.identityHash).toBe(identityHash1);
    expect(poll2Body?.snapshotId).not.toBe(firstSnapshotId);
    const freshPin1 = poll2Body?.pin ?? "";
    expect(freshPin1.length).toBeGreaterThan(0);
    expect(freshPin1).not.toBe(oldPin1);

    // Picker refreshed /api/launcher/sessions and selected the fresh pin (NOT the expired cached pin)
    expect(sessionsFetchCount).toBe(2);
    expect(h.api.getState().pinnedSessionKey).toBe(freshPin1);
    expect(h.api.getState().explicitlySelectedKey).toBe(freshPin1);
    expect(h.getEl("btn-ambiguous-start").disabled).toBe(false);

    // A 3rd retry before start still succeeds with freshPin1 (no false ambiguous_bind_nonce)
    const poll3Res = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(issuedNonce)}`, {
      headers: {
        Origin: addr.localUrl,
        "Sec-Fetch-Site": "same-origin",
        Authorization: bearerHeader,
      },
    });
    expect(poll3Res.status).toBe(200);
    expect(await poll3Res.json()).toMatchObject({
      status: "matched",
      matched: true,
      pin: freshPin1,
      identityHash: identityHash1,
      pinRefreshed: true,
    });

    // Switch to local mode and start the share via the picker -> succeeds with HTTP 200 using freshPin1!
    h.api.getState().selectedOptions.online = false;
    h.getEl("btn-ambiguous-start").click();
    await new Promise((r) => setTimeout(r, 120));

    expect(startSentPin).toBe(freshPin1);
    expect(startStatus).toBe(200);
    expect(h.api.getState().activeShare).not.toBeNull();
  });

  test("Astra R21-2b: unresolvable expired bind returns 409 stale_selection and picker refreshes sessions without adopting expired cache", async () => {
    tmpRoot = mkdtempSync(join(tmpdir(), "peekfeed-bind-stale-409-"));
    const workspaceDir = join(tmpRoot, "workspace");
    mkdirSync(workspaceDir, { recursive: true, mode: 0o755 });
    writeFileSync(join(workspaceDir, "README.md"), "# synthetic\n");

    const claudeDir = join(tmpRoot, "claude-projects");
    const emptyClaudeDir = join(tmpRoot, "claude-projects-empty");
    mkdirSync(emptyClaudeDir, { recursive: true });

    const claudeRec = (uuid: string, text: string) => ({
      type: "assistant",
      uuid,
      cwd: workspaceDir,
      timestamp: new Date().toISOString(),
      message: { role: "assistant", content: [{ type: "text", text }] },
    });
    const writeJsonl = (filePath: string, mtimeMs: number, ...records: unknown[]) => {
      mkdirSync(dirname(filePath), { recursive: true });
      writeFileSync(filePath, records.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
      const t = new Date(mtimeMs);
      utimesSync(filePath, t, t);
      return filePath;
    };
    const now = Date.now();
    const s1 = writeJsonl(join(claudeDir, "proj", "stale-1.jsonl"), now, claudeRec("st1", "Session One"));
    writeJsonl(join(claudeDir, "proj", "stale-2.jsonl"), now - 4_000, claudeRec("st2", "Session Two"));

    const discoverOptions = {
      claudeProjectsDir: claudeDir,
      codexSessionsDir: join(tmpRoot, "empty-codex"),
      antigravityBrainDir: join(tmpRoot, "empty-ag"),
      includeDefaultAgentDirs: false,
    };

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      renderHtml: renderLauncherPickerHtml,
      disableControlFile: true,
      consentConfigDir: join(tmpRoot, "consents"),
      pinTtlMs: 120,
      bindTtlMs: 30_000,
      discoverOptions,
    });
    activeLauncher = launcher;
    const addr = await launcher.start();

    const bootRes = await fetch(`${addr.localUrl}/api/launcher/bootstrap`, {
      method: "POST",
      headers: {
        Origin: addr.localUrl,
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ bootstrap: addr.bootstrapToken }),
    });
    const boot = (await bootRes.json()) as { sessionBearer: string };
    const getHeaders = {
      Origin: addr.localUrl,
      "Sec-Fetch-Site": "same-origin",
      Authorization: `Bearer ${boot.sessionBearer}`,
    };
    const postHeaders = { ...getHeaders, "Content-Type": "application/json" };

    expect((await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders })).status).toBe(200);
    const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({}),
    });
    expect(bindRes.status).toBe(200);
    const bind = (await bindRes.json()) as { nonce: string; command: string };

    appendFileSync(
      s1,
      JSON.stringify({
        type: "assistant",
        uuid: "u-stale-call",
        cwd: workspaceDir,
        timestamp: new Date().toISOString(),
        message: {
          role: "assistant",
          content: [{ type: "tool_use", id: "call-stale-1", name: "Bash", input: { command: bind.command } }],
        },
      }) +
        "\n" +
        JSON.stringify({
          type: "user",
          uuid: "u-stale-res",
          cwd: workspaceDir,
          timestamp: new Date().toISOString(),
          message: {
            role: "user",
            content: [{ type: "tool_result", tool_use_id: "call-stale-1", content: bind.nonce }],
          },
        }) +
        "\n",
    );

    const poll1 = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
      headers: getHeaders,
    });
    expect(poll1.status).toBe(200);

    // Expire snapshot S1 and make rediscovery unable to resolve the matched candidate into a fresh snapshot
    await new Promise((r) => setTimeout(r, 170));
    discoverOptions.claudeProjectsDir = emptyClaudeDir;

    const poll2 = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
      headers: getHeaders,
    });
    expect(poll2.status).toBe(409);
    expect(await poll2.json()).toMatchObject({ error: "stale_selection", code: "stale_selection" });

    // Bind nonce is evicted after 409 stale_selection
    const poll3 = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
      headers: getHeaders,
    });
    expect(poll3.status).toBe(404);

    // Picker part 1: 409 stale_selection stops polling, refreshes /api/launcher/sessions, and adopts fresh list
    const html = renderLauncherPickerHtml({
      workspaceName: "synthetic-ws",
      tunnelAvailable: true,
    });
    let staleSessionsCalls = 0;
    const hStale = createPickerHarness({
      html,
      hash: "#bootstrap=boot_stale_409",
      useFakeTimeouts: true,
      fetchImpl: async (url, init) => {
        if (url === "/api/launcher/bootstrap") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ sessionBearer: "bearer_stale", expiresAt: Date.now() + 600_000 }),
          };
        }
        if (url === "/api/launcher/active") {
          return { ok: true, status: 200, json: async () => ({ active: false, share: null, pendingKnocks: [] }) };
        }
        if (url === "/api/launcher/consents") {
          return { ok: true, status: 200, json: async () => ({ consents: [], suggestions: [] }) };
        }
        if (url === "/api/launcher/sessions") {
          staleSessionsCalls += 1;
          const gen = staleSessionsCalls;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              snapshotId: `snap-${gen}`,
              ambiguous: true,
              ambiguousPins: [`pin_1_g${gen}`, `pin_2_g${gen}`],
              sessions: [
                { id: "s1", pin: `pin_1_g${gen}`, identityHash: "ident_1", agent: "claude", title: "S1", matchesWorkspace: true },
                { id: "s2", pin: `pin_2_g${gen}`, identityHash: "ident_2", agent: "claude", title: "S2", matchesWorkspace: true },
              ],
            }),
          };
        }
        if (url === "/api/launcher/bind" && init?.method === "POST") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ nonce: "pf-bind-stale", command: "echo pf-bind-stale", expiresAt: Date.now() + 60_000 }),
          };
        }
        if (url === "/api/launcher/bind/pf-bind-stale") {
          return {
            ok: false,
            status: 409,
            json: async () => ({ error: "stale_selection", code: "stale_selection" }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 20));
    hStale.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 20));
    expect(staleSessionsCalls).toBe(1);
    for (const [id, entry] of Array.from(hStale.timeoutCallbacks.entries())) {
      if (entry.ms === 1500) hStale.timeoutCallbacks.delete(id);
    }
    await hStale.api.pollNonceBind();

    expect(hStale.api.getState().activeNonce).toBeNull();
    expect(staleSessionsCalls).toBe(2);
    expect(hStale.api.getState().currentSessions.map((s: { pin?: string }) => s.pin)).toEqual([
      "pin_1_g2",
      "pin_2_g2",
    ]);
    expect(hStale.api.getState().nonceStatusText).toContain("更新しました");

    // Picker part 2: if server returns a rotated pin while local cache holds an expired pin with the SAME
    // identityHash, and refresh fails, picker MUST NOT fall back to selecting the expired cached pin.
    let failRefreshCalls = 0;
    const hFailRefresh = createPickerHarness({
      html,
      hash: "#bootstrap=boot_fail_refresh",
      useFakeTimeouts: true,
      fetchImpl: async (url, init) => {
        if (url === "/api/launcher/bootstrap") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ sessionBearer: "bearer_fail_refresh", expiresAt: Date.now() + 600_000 }),
          };
        }
        if (url === "/api/launcher/active") {
          return { ok: true, status: 200, json: async () => ({ active: false, share: null, pendingKnocks: [] }) };
        }
        if (url === "/api/launcher/consents") {
          return { ok: true, status: 200, json: async () => ({ consents: [], suggestions: [] }) };
        }
        if (url === "/api/launcher/sessions") {
          failRefreshCalls += 1;
          if (failRefreshCalls === 1) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                snapshotId: "snap-old",
                ambiguous: true,
                ambiguousPins: ["pin_1_expired", "pin_2_expired"],
                sessions: [
                  { id: "s1", pin: "pin_1_expired", identityHash: "ident_1", agent: "claude", title: "S1", matchesWorkspace: true },
                  { id: "s2", pin: "pin_2_expired", identityHash: "ident_2", agent: "claude", title: "S2", matchesWorkspace: true },
                ],
              }),
            };
          }
          return { ok: false, status: 500, json: async () => ({ error: "refresh_failed" }) };
        }
        if (url === "/api/launcher/bind" && init?.method === "POST") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ nonce: "pf-bind-failref", command: "echo pf-bind-failref", expiresAt: Date.now() + 60_000 }),
          };
        }
        if (url === "/api/launcher/bind/pf-bind-failref") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              status: "matched",
              matched: true,
              pin: "pin_1_fresh",
              id: "s1",
              identityHash: "ident_1",
            }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 20));
    hFailRefresh.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 20));
    for (const [id, entry] of Array.from(hFailRefresh.timeoutCallbacks.entries())) {
      if (entry.ms === 1500) hFailRefresh.timeoutCallbacks.delete(id);
    }
    await hFailRefresh.api.pollNonceBind();

    expect(failRefreshCalls).toBe(2);
    expect(hFailRefresh.api.getState().pinnedSessionKey).toBe("");
    expect(hFailRefresh.api.getState().explicitlySelectedKey).toBe("");
    expect(hFailRefresh.getEl("btn-ambiguous-start").disabled).toBe(true);
  });

  test("Astra resync ordering: older buffered event matching an existing snapshot ID lowers firstSeq, preserves newer payload, and keeps A before B in feed DOM", async () => {
    const fullDisclosure = {
      level: "activity_plus_chat",
      includeRawStdout: false,
      includeRawFileContent: false,
      includeSubagentLogs: false,
      redactPii: false,
      attachmentPolicy: "summary_only",
    };

    // Case 1: Buffered SSE has A@seq1, retained history snapshot has [B@seq2, A_updated@seq3].
    // Merged feed must keep A's updated payload from seq 3 AND display A (firstSeq 1) before B (firstSeq 2).
    {
      const html = renderGuestUiHtml({ shareUrl: "https://example.test/s" });
      let currentRev = 1;
      let holdResyncBacklog = false;
      let backlogHeld = false;
      let releaseResyncBacklog = () => {};
      let resyncSnapshotEvents: Array<Record<string, unknown>> = [];

      const h = createGuestHarness({
        html,
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            const latestSeq = currentRev === 1 ? 0 : 3;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                remainingMs: 3_600_000,
                viewerCount: 1,
                disclosure: fullDisclosure,
                disclosureRevision: currentRev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                latestSeq,
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const parsed = new URL(url, "https://example.test");
            const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0");
            const limit = Number(parsed.searchParams.get("limit") ?? "500");
            if (holdResyncBacklog) {
              holdResyncBacklog = false;
              backlogHeld = true;
              await new Promise<void>((resolve) => {
                releaseResyncBacklog = resolve;
              });
            }
            const sourceEvents = currentRev === 1 ? [] : resyncSnapshotEvents;
            const matching = sourceEvents.filter((ev) => Number(ev.seq) > afterSeq);
            const slice = matching.slice(0, limit);
            const nextCursor = slice.length > 0 ? Number(slice[slice.length - 1]!.seq) : afterSeq;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: slice,
                nextCursor,
                hasMore: matching.length > slice.length,
                disclosure: fullDisclosure,
                disclosureLevel: "activity_plus_chat",
                disclosureRevision: currentRev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_resync_order_1", "tok_resync_order_1");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 20));

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      // Trigger disclosure resync to revision 2 and hold backlog fetch in flight
      currentRev = 2;
      holdResyncBacklog = true;
      resyncSnapshotEvents = [
        {
          id: "ev-b",
          seq: 2,
          ts: 2002,
          kind: "chat",
          payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Event B (seq 2)" },
        },
        {
          id: "ev-a",
          seq: 3,
          ts: 2003,
          kind: "chat",
          payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Event A updated (seq 3)" },
        },
      ];

      emitSse("disclosure", {
        level: "activity_plus_chat",
        allowedGuestViews: ["all", "chat_only", "activity_only"],
        disclosureRevision: 2,
      });
      await new Promise((r) => setTimeout(r, 15));
      expect(backlogHeld).toBe(true);

      // Buffer older A@seq1 via live SSE while retained history snapshot [B@seq2, A_updated@seq3] is in flight
      emitSse("stream_event", {
        id: "ev-a",
        seq: 1,
        ts: 2001,
        kind: "chat",
        payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Event A initial (seq 1)" },
      });

      releaseResyncBacklog();
      for (let i = 0; i < 40 && h.api.getState().disclosureResyncPending; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }

      const state = h.api.getState();
      expect(state.disclosureResyncPending).toBe(false);
      expect(state.maxSeenSeq).toBe(3);
      expect(state.received.map((e) => e.id)).toEqual(["ev-a", "ev-b"]);

      const recA = state.received[0] as {
        id?: string;
        seq?: number;
        firstSeq?: number;
        latestSeq?: number;
        payload?: { text?: string };
      };
      const recB = state.received[1] as {
        id?: string;
        seq?: number;
        firstSeq?: number;
        latestSeq?: number;
        payload?: { text?: string };
      };
      expect(recA.firstSeq).toBe(1);
      expect(recA.latestSeq).toBe(3);
      expect(recA.seq).toBe(3);
      expect(recA.payload?.text).toBe("Event A updated (seq 3)");
      expect(recB.firstSeq).toBe(2);
      expect(recB.latestSeq).toBe(2);
      expect(recB.seq).toBe(2);
      expect(recB.payload?.text).toBe("Event B (seq 2)");

      const feedHtml = h.getEl("g-feed").innerHTML;
      const idxA = feedHtml.indexOf("Event A updated (seq 3)");
      const idxB = feedHtml.indexOf("Event B (seq 2)");
      expect(idxA).toBeGreaterThan(-1);
      expect(idxB).toBeGreaterThan(-1);
      expect(idxA).toBeLessThan(idxB);
      expect(feedHtml).not.toContain("Event A initial (seq 1)");
    }

    // Case 2: Out-of-order & duplicate buffered events (older + newer revisions for A, plus an older goal_update)
    // must lower firstSeq to minimum, keep the highest-seq payload/goal, and maintain sequence tracking and DOM order.
    {
      const html = renderGuestUiHtml({ shareUrl: "https://example.test/s" });
      let currentRev = 1;
      let holdResyncBacklog = false;
      let backlogHeld = false;
      let releaseResyncBacklog = () => {};
      let resyncSnapshotEvents: Array<Record<string, unknown>> = [];

      const h = createGuestHarness({
        html,
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            const latestSeq = currentRev === 1 ? 0 : 5;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                remainingMs: 3_600_000,
                viewerCount: 1,
                disclosure: fullDisclosure,
                disclosureRevision: currentRev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
                latestSeq,
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const parsed = new URL(url, "https://example.test");
            const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0");
            const limit = Number(parsed.searchParams.get("limit") ?? "500");
            if (holdResyncBacklog) {
              holdResyncBacklog = false;
              backlogHeld = true;
              await new Promise<void>((resolve) => {
                releaseResyncBacklog = resolve;
              });
            }
            const sourceEvents = currentRev === 1 ? [] : resyncSnapshotEvents;
            const matching = sourceEvents.filter((ev) => Number(ev.seq) > afterSeq);
            const slice = matching.slice(0, limit);
            const nextCursor = slice.length > 0 ? Number(slice[slice.length - 1]!.seq) : afterSeq;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: slice,
                nextCursor,
                hasMore: matching.length > slice.length,
                disclosure: fullDisclosure,
                disclosureLevel: "activity_plus_chat",
                disclosureRevision: currentRev,
                allowedGuestViews: ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_resync_order_2", "tok_resync_order_2");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 20));

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      currentRev = 2;
      holdResyncBacklog = true;
      resyncSnapshotEvents = [
        {
          id: "ev-b",
          seq: 3,
          ts: 3003,
          kind: "chat",
          payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Event B (seq 3)" },
        },
        {
          id: "ev-a",
          seq: 4,
          ts: 3004,
          kind: "chat",
          payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Event A snapshot (seq 4)" },
        },
        {
          id: "ev-goal",
          seq: 5,
          ts: 3005,
          kind: "goal_update",
          payload: { goal: "Current Goal seq 5" },
        },
      ];

      emitSse("disclosure", {
        level: "activity_plus_chat",
        allowedGuestViews: ["all", "chat_only", "activity_only"],
        disclosureRevision: 2,
      });
      await new Promise((r) => setTimeout(r, 15));
      expect(backlogHeld).toBe(true);

      // Out-of-order and duplicate buffered events for ev-a, plus an older buffered goal_update
      emitSse("stream_event", {
        id: "ev-a",
        seq: 2,
        ts: 3002,
        kind: "chat",
        payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Event A v2 (seq 2)" },
      });
      emitSse("stream_event", {
        id: "ev-a",
        seq: 1,
        ts: 3001,
        kind: "chat",
        payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Event A v1 (seq 1)" },
      });
      emitSse("stream_event", {
        id: "ev-a",
        seq: 6,
        ts: 3006,
        kind: "chat",
        payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Event A final (seq 6)" },
      });
      emitSse("stream_event", {
        id: "ev-a",
        seq: 1,
        ts: 3001,
        kind: "chat",
        payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Event A v1 dup (seq 1)" },
      });
      emitSse("stream_event", {
        id: "ev-goal",
        seq: 2,
        ts: 3002,
        kind: "goal_update",
        payload: { goal: "Stale Goal seq 2" },
      });

      releaseResyncBacklog();
      for (let i = 0; i < 40 && h.api.getState().disclosureResyncPending; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }

      const state = h.api.getState();
      expect(state.disclosureResyncPending).toBe(false);
      expect(state.maxSeenSeq).toBe(6);
      expect(state.received.map((e) => e.id)).toEqual(["ev-a", "ev-goal", "ev-b"]);

      const recA = state.received[0] as { firstSeq?: number; latestSeq?: number; seq?: number; payload?: { text?: string } };
      const recGoal = state.received[1] as { firstSeq?: number; latestSeq?: number; seq?: number; payload?: { goal?: string } };
      const recB = state.received[2] as { firstSeq?: number; latestSeq?: number; seq?: number; payload?: { text?: string } };
      expect(recA.firstSeq).toBe(1);
      expect(recA.latestSeq).toBe(6);
      expect(recA.seq).toBe(6);
      expect(recA.payload?.text).toBe("Event A final (seq 6)");
      expect(recGoal.firstSeq).toBe(2);
      expect(recGoal.latestSeq).toBe(5);
      expect(recGoal.payload?.goal).toBe("Current Goal seq 5");
      expect(recB.firstSeq).toBe(3);
      expect(recB.latestSeq).toBe(3);

      const feedHtml = h.getEl("g-feed").innerHTML;
      const idxA = feedHtml.indexOf("Event A final (seq 6)");
      const idxB = feedHtml.indexOf("Event B (seq 3)");
      expect(idxA).toBeGreaterThan(-1);
      expect(idxB).toBeGreaterThan(-1);
      expect(idxA).toBeLessThan(idxB);
      expect(feedHtml).not.toContain("Event A v1");
      expect(feedHtml).not.toContain("Event A v2");
      expect(feedHtml).not.toContain("Event A snapshot (seq 4)");
      expect(h.getEl("g-goal").innerHTML).toContain("Current Goal seq 5");
      expect(h.getEl("g-goal").innerHTML).not.toContain("Stale Goal seq 2");
    }
  });

  test("Astra R22-1: bind poll rechecks nonce and pin expiration AFTER candidate scan so expiry during scan never returns 200 matched with an expired pin or nonce", async () => {
    tmpRoot = mkdtempSync(join(tmpdir(), "peekfeed-bind-scan-expiry-"));
    const workspaceDir = join(tmpRoot, "workspace");
    mkdirSync(workspaceDir, { recursive: true, mode: 0o755 });
    writeFileSync(join(workspaceDir, "README.md"), "# synthetic\n");

    const claudeDir = join(tmpRoot, "claude-projects");
    const emptyClaudeDir = join(tmpRoot, "claude-projects-empty");
    mkdirSync(emptyClaudeDir, { recursive: true });

    const claudeRec = (uuid: string, text: string) => ({
      type: "assistant",
      uuid,
      cwd: workspaceDir,
      timestamp: new Date().toISOString(),
      message: { role: "assistant", content: [{ type: "text", text }] },
    });
    const writeJsonl = (filePath: string, mtimeMs: number, ...records: unknown[]) => {
      mkdirSync(dirname(filePath), { recursive: true });
      writeFileSync(filePath, records.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
      const t = new Date(mtimeMs);
      utimesSync(filePath, t, t);
      return filePath;
    };
    const appendBindExec = (filePath: string, idPrefix: string, nonce: string, command: string) => {
      appendFileSync(
        filePath,
        JSON.stringify({
          type: "assistant",
          uuid: `${idPrefix}-call`,
          cwd: workspaceDir,
          timestamp: new Date().toISOString(),
          message: {
            role: "assistant",
            content: [{ type: "tool_use", id: `${idPrefix}-tu`, name: "Bash", input: { command } }],
          },
        }) +
          "\n" +
          JSON.stringify({
            type: "user",
            uuid: `${idPrefix}-res`,
            cwd: workspaceDir,
            timestamp: new Date().toISOString(),
            message: {
              role: "user",
              content: [{ type: "tool_result", tool_use_id: `${idPrefix}-tu`, content: nonce }],
            },
          }) +
          "\n",
      );
    };

    const baseTime = Date.now();
    const s1 = writeJsonl(join(claudeDir, "proj", "scan-1.jsonl"), baseTime, claudeRec("sc1", "Scan Session One"));
    writeJsonl(join(claudeDir, "proj", "scan-2.jsonl"), baseTime - 4_000, claudeRec("sc2", "Scan Session Two"));

    let fakeNow = baseTime;
    let onScanRead: (() => void) | null = null;
    const discoverOptions = {
      claudeProjectsDir: claudeDir,
      codexSessionsDir: join(tmpRoot, "empty-codex"),
      antigravityBrainDir: join(tmpRoot, "empty-ag"),
      includeDefaultAgentDirs: false,
    };

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      renderHtml: renderLauncherPickerHtml,
      disableControlFile: true,
      consentConfigDir: join(tmpRoot, "consents"),
      pinTtlMs: 200,
      bindTtlMs: 500,
      now: () => fakeNow,
      bindScanFsOps: {
        readSync: ((...args: Parameters<typeof readSync>) => {
          const hook = onScanRead;
          onScanRead = null;
          hook?.();
          return readSync(...args);
        }) as typeof readSync,
      },
      discoverOptions,
    });
    activeLauncher = launcher;
    const addr = await launcher.start();

    const bootRes = await fetch(`${addr.localUrl}/api/launcher/bootstrap`, {
      method: "POST",
      headers: {
        Origin: addr.localUrl,
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ bootstrap: addr.bootstrapToken }),
    });
    const boot = (await bootRes.json()) as { sessionBearer: string };
    const getHeaders = {
      Origin: addr.localUrl,
      "Sec-Fetch-Site": "same-origin",
      Authorization: `Bearer ${boot.sessionBearer}`,
    };
    const postHeaders = { ...getHeaders, "Content-Type": "application/json" };

    // Case A: Nonce expires DURING candidate scan (while pin is still valid) -> MUST return 410, NOT 200 matched
    {
      const sessRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes.status).toBe(200);
      const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({}),
      });
      expect(bindRes.status).toBe(200);
      const bind = (await bindRes.json()) as { nonce: string; command: string };
      appendBindExec(s1, "nonce-exp", bind.nonce, bind.command);

      // Advance clock past bindTtlMs (500ms) while inside scanCandidatesForBindNonceReport
      onScanRead = () => {
        fakeNow += 600;
      };
      const pollRes = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(pollRes.status).toBe(410);
      expect(await pollRes.json()).toMatchObject({ error: "Bind nonce expired" });

      // Evicted on follow-up
      const followUp = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(followUp.status).toBe(404);
    }

    // Case B: Pin expires DURING candidate scan (while nonce is still valid) and rediscovery fails ->
    // MUST return 409 stale_selection, NOT 200 matched with the expired pin
    {
      discoverOptions.claudeProjectsDir = claudeDir;
      const sessRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes.status).toBe(200);
      const snap = (await sessRes.json()) as { sessions: Array<{ pin: string; title: string }> };
      const oldPin = (snap.sessions.find((s) => s.title.includes("Scan Session One")) ?? snap.sessions[0]!).pin;

      const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({}),
      });
      expect(bindRes.status).toBe(200);
      const bind = (await bindRes.json()) as { nonce: string; command: string };
      appendBindExec(s1, "pin-exp-stale", bind.nonce, bind.command);

      // Advance past pinTtlMs (200ms) but stay within bindTtlMs (500ms), and break rediscovery
      onScanRead = () => {
        fakeNow += 250;
        discoverOptions.claudeProjectsDir = emptyClaudeDir;
      };
      const pollRes = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(pollRes.status).toBe(409);
      expect(await pollRes.json()).toMatchObject({ error: "stale_selection", code: "stale_selection" });

      // Confirm /api/launcher/start indeed rejects the expired pin
      const startOldRes = await fetch(`${addr.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: "00000000-0000-4000-8000-000000000221",
          target: { kind: "discovered", pin: oldPin },
          online: false,
          level: "activity_plus_chat",
          admissionMode: "manual",
          ttl: "1h",
          shareAll: false,
        }),
      });
      expect(startOldRes.status).toBe(409);
      expect(await startOldRes.json()).toMatchObject({ error: "stale_selection" });
    }

    // Case C: Pin expires DURING candidate scan (while nonce is still valid) and rediscovery succeeds ->
    // MUST NOT return the expired pin; must refresh and return a fresh pin accepted by /api/launcher/start
    {
      discoverOptions.claudeProjectsDir = claudeDir;
      const sessRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes.status).toBe(200);
      const snap = (await sessRes.json()) as {
        snapshotId: string;
        sessions: Array<{ pin: string; identityHash: string; title: string }>;
      };
      const first = snap.sessions.find((s) => s.title.includes("Scan Session One")) ?? snap.sessions[0]!;
      const oldPin = first.pin;

      const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({}),
      });
      expect(bindRes.status).toBe(200);
      const bind = (await bindRes.json()) as { nonce: string; command: string };
      appendBindExec(s1, "pin-exp-refresh", bind.nonce, bind.command);

      // Advance past pinTtlMs (200ms) during scan while staying within bindTtlMs (500ms)
      onScanRead = () => {
        fakeNow += 250;
      };
      const pollRes = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(pollRes.status).toBe(200);
      const pollBody = (await pollRes.json()) as {
        status: string;
        matched: boolean;
        pin: string;
        snapshotId: string;
        identityHash: string;
        pinRefreshed?: boolean;
      };
      expect(pollBody.status).toBe("matched");
      expect(pollBody.matched).toBe(true);
      expect(pollBody.pinRefreshed).toBe(true);
      expect(pollBody.pin).not.toBe(oldPin);
      expect(pollBody.snapshotId).not.toBe(snap.snapshotId);
      expect(pollBody.identityHash).toBe(first.identityHash);

      // Confirm /api/launcher/start rejects the expired oldPin and accepts the refreshed pin
      const startOldRes = await fetch(`${addr.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: "00000000-0000-4000-8000-000000000222",
          target: { kind: "discovered", pin: oldPin },
          online: false,
          level: "activity_plus_chat",
          admissionMode: "manual",
          ttl: "1h",
          shareAll: false,
        }),
      });
      expect(startOldRes.status).toBe(409);

      const startFreshRes = await fetch(`${addr.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: "00000000-0000-4000-8000-000000000223",
          target: { kind: "discovered", pin: pollBody.pin },
          online: false,
          level: "activity_plus_chat",
          admissionMode: "manual",
          ttl: "1h",
          shareAll: false,
        }),
      });
      expect(startFreshRes.status).toBe(200);
    }

    // Case D: Cached match retry (record.matched already set) where nonce expires DURING retry scan ->
    // MUST return 410, NOT 200 matched
    {
      discoverOptions.claudeProjectsDir = claudeDir;
      const sessRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes.status).toBe(200);
      const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({}),
      });
      expect(bindRes.status).toBe(200);
      const bind = (await bindRes.json()) as { nonce: string; command: string };
      appendBindExec(s1, "cached-retry-exp", bind.nonce, bind.command);

      // First poll succeeds and caches record.matched
      const firstPoll = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(firstPoll.status).toBe(200);
      expect(await firstPoll.json()).toMatchObject({ status: "matched", matched: true });

      // Retry poll: nonce expires DURING candidate scan -> MUST return 410, NOT 200 matched
      onScanRead = () => {
        fakeNow += 600;
      };
      const retryPollRes = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(retryPollRes.status).toBe(410);
      expect(await retryPollRes.json()).toMatchObject({ error: "Bind nonce expired" });
    }
  });

  test("Astra R22-2: overlapping periodic refreshAll() superseding bind fetchSessions() still resolves matched session, and bindGeneration change still cancels it", async () => {
    const html = renderLauncherPickerHtml({
      workspaceName: "synthetic-ws",
      tunnelAvailable: true,
    });

    // Part A: Overlapping refreshAll() supersedes bind-triggered fetchSessions() during rotated-pin resolution
    {
      let sessionsCalls = 0;
      let bindFetchStarted = false;
      let releaseSupersedingFetch = () => {};
      let supersedingFetchStarted = false;

      const h = createPickerHarness({
        html,
        hash: "#bootstrap=boot_overlap_ok",
        useFakeTimeouts: true,
        fetchImpl: async (url, init) => {
          if (url === "/api/launcher/bootstrap") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ sessionBearer: "bearer_overlap_ok", expiresAt: Date.now() + 600_000 }),
            };
          }
          if (url === "/api/launcher/active") {
            return { ok: true, status: 200, json: async () => ({ active: false, share: null, pendingKnocks: [] }) };
          }
          if (url === "/api/launcher/consents") {
            return { ok: true, status: 200, json: async () => ({ consents: [], suggestions: [] }) };
          }
          if (url === "/api/launcher/sessions") {
            sessionsCalls += 1;
            const callNum = sessionsCalls;
            if (callNum === 1) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  snapshotId: "snap-old",
                  ambiguous: true,
                  ambiguousPins: ["pin_1_old", "pin_2_old"],
                  sessions: [
                    { id: "s1", pin: "pin_1_old", identityHash: "ident_1", agent: "claude", title: "S1", matchesWorkspace: true },
                    { id: "s2", pin: "pin_2_old", identityHash: "ident_2", agent: "claude", title: "S2", matchesWorkspace: true },
                  ],
                }),
              };
            }
            if (callNum === 2) {
              // Bind-triggered fetchSessions(): hold in flight until aborted by overlapping refreshAll()
              bindFetchStarted = true;
              await new Promise<void>((_, reject) => {
                const sig = init?.signal;
                if (sig?.aborted) {
                  reject(sig.reason ?? new Error("aborted"));
                  return;
                }
                sig?.addEventListener("abort", () => reject(sig.reason ?? new Error("aborted")));
              });
            }
            // Call 3: periodic refreshAll() fetchSessions()
            supersedingFetchStarted = true;
            await new Promise<void>((resolve) => {
              releaseSupersedingFetch = resolve;
            });
            return {
              ok: true,
              status: 200,
              json: async () => ({
                snapshotId: "snap-fresh",
                ambiguous: true,
                ambiguousPins: ["pin_1_fresh", "pin_2_fresh"],
                sessions: [
                  { id: "s1", pin: "pin_1_fresh", identityHash: "ident_1", agent: "claude", title: "S1", matchesWorkspace: true },
                  { id: "s2", pin: "pin_2_fresh", identityHash: "ident_2", agent: "claude", title: "S2", matchesWorkspace: true },
                ],
              }),
            };
          }
          if (url === "/api/launcher/bind" && init?.method === "POST") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ nonce: "pf-bind-overlap", command: "echo pf-bind-overlap", expiresAt: Date.now() + 60_000 }),
            };
          }
          if (url === "/api/launcher/bind/pf-bind-overlap") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                status: "matched",
                matched: true,
                pin: "pin_1_fresh",
                id: "s1",
                identityHash: "ident_1",
                snapshotId: "snap-fresh",
                pinRefreshed: true,
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      await new Promise((r) => setTimeout(r, 20));
      h.getEl("btn-nonce-bind").click();
      await new Promise((r) => setTimeout(r, 20));
      for (const [id, entry] of Array.from(h.timeoutCallbacks.entries())) {
        if (entry.ms === 1500) h.timeoutCallbacks.delete(id);
      }

      // Start bind poll -> matches rotated pin -> triggers fetchSessions() #2
      const pollPromise = h.api.pollNonceBind();
      for (let i = 0; i < 20 && !bindFetchStarted; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(bindFetchStarted).toBe(true);
      expect(sessionsCalls).toBe(2);

      // Periodic refreshAll() fires concurrently and supersedes fetchSessions() #2 with #3
      const refreshPromise = h.api.refreshAll();
      for (let i = 0; i < 20 && !supersedingFetchStarted; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(supersedingFetchStarted).toBe(true);
      expect(sessionsCalls).toBe(3);

      // Let refreshAll()'s fetchSessions() #3 finish
      releaseSupersedingFetch();
      await Promise.all([pollPromise, refreshPromise]);

      const state = h.api.getState();
      expect(state.pinnedSessionKey).toBe("pin_1_fresh");
      expect(state.explicitlySelectedKey).toBe("pin_1_fresh");
      expect(state.nonceStatusText).toBe("対象セッションを特定しました。");
      expect(h.getEl("btn-ambiguous-start").disabled).toBe(false);
    }

    // Part B: bindGeneration change while awaiting the superseding fetchSessions() still cancels cleanly
    {
      let sessionsCalls = 0;
      let bindFetchStarted = false;
      let supersedingFetchStarted = false;
      let releaseSupersedingFetch = () => {};

      const h = createPickerHarness({
        html,
        hash: "#bootstrap=boot_overlap_cancel",
        useFakeTimeouts: true,
        fetchImpl: async (url, init) => {
          if (url === "/api/launcher/bootstrap") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ sessionBearer: "bearer_overlap_cancel", expiresAt: Date.now() + 600_000 }),
            };
          }
          if (url === "/api/launcher/active") {
            return { ok: true, status: 200, json: async () => ({ active: false, share: null, pendingKnocks: [] }) };
          }
          if (url === "/api/launcher/consents") {
            return { ok: true, status: 200, json: async () => ({ consents: [], suggestions: [] }) };
          }
          if (url === "/api/launcher/sessions") {
            sessionsCalls += 1;
            const callNum = sessionsCalls;
            if (callNum === 1) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  snapshotId: "snap-old",
                  ambiguous: true,
                  ambiguousPins: ["pin_1_old", "pin_2_old"],
                  sessions: [
                    { id: "s1", pin: "pin_1_old", identityHash: "ident_1", agent: "claude", title: "S1", matchesWorkspace: true },
                    { id: "s2", pin: "pin_2_old", identityHash: "ident_2", agent: "claude", title: "S2", matchesWorkspace: true },
                  ],
                }),
              };
            }
            if (callNum === 2) {
              bindFetchStarted = true;
              await new Promise<void>((_, reject) => {
                const sig = init?.signal;
                if (sig?.aborted) {
                  reject(sig.reason ?? new Error("aborted"));
                  return;
                }
                sig?.addEventListener("abort", () => reject(sig.reason ?? new Error("aborted")));
              });
            }
            supersedingFetchStarted = true;
            await new Promise<void>((resolve) => {
              releaseSupersedingFetch = resolve;
            });
            return {
              ok: true,
              status: 200,
              json: async () => ({
                snapshotId: "snap-fresh",
                ambiguous: true,
                ambiguousPins: ["pin_1_fresh", "pin_2_fresh"],
                sessions: [
                  { id: "s1", pin: "pin_1_fresh", identityHash: "ident_1", agent: "claude", title: "S1", matchesWorkspace: true },
                  { id: "s2", pin: "pin_2_fresh", identityHash: "ident_2", agent: "claude", title: "S2", matchesWorkspace: true },
                ],
              }),
            };
          }
          if (url === "/api/launcher/bind" && init?.method === "POST") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ nonce: "pf-bind-cancel", command: "echo pf-bind-cancel", expiresAt: Date.now() + 60_000 }),
            };
          }
          if (url === "/api/launcher/bind/pf-bind-cancel") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                status: "matched",
                matched: true,
                pin: "pin_1_fresh",
                id: "s1",
                identityHash: "ident_1",
                snapshotId: "snap-fresh",
                pinRefreshed: true,
              }),
            };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      await new Promise((r) => setTimeout(r, 20));
      h.getEl("btn-nonce-bind").click();
      await new Promise((r) => setTimeout(r, 20));
      for (const [id, entry] of Array.from(h.timeoutCallbacks.entries())) {
        if (entry.ms === 1500) h.timeoutCallbacks.delete(id);
      }

      const pollPromise = h.api.pollNonceBind();
      for (let i = 0; i < 20 && !bindFetchStarted; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(bindFetchStarted).toBe(true);

      const refreshPromise = h.api.refreshAll();
      for (let i = 0; i < 20 && !supersedingFetchStarted; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(supersedingFetchStarted).toBe(true);

      // User cancels bind / explicitly selects session 2 before the superseding fetch settles -> advances bindGeneration
      h.api.selectCandidateExplicitly("pin_2_old");
      const genAfterManual = h.api.getState().bindGeneration;

      releaseSupersedingFetch();
      await Promise.all([pollPromise, refreshPromise]);

      // Old bind handler MUST NOT override user's selection (reconciled to pin_2_fresh by identityHash)
      // or claim it selected s1.
      const state = h.api.getState();
      expect(state.bindGeneration).toBe(genAfterManual);
      expect(state.pinnedSessionKey).toBe("pin_2_fresh");
      expect(state.explicitlySelectedKey).toBe("pin_2_fresh");
      expect(state.nonceStatusText).not.toBe("対象セッションを特定しました。");
    }
  });

  test("Astra R22-3: compacted overflow gaps report exact [minLost, maxLost] pigeonhole bounds instead of proportional estimates", async () => {
    const runCompactedBoundsCase = async (opts: {
      bufferedSeqs: number[];
      overflowSeqs: number[];
      minRetainedSeq: number;
      initialBacklogMaxSeq?: number;
    }) => {
      let holdFirstBacklogPage = false;
      let backlogHeld = false;
      let releaseFirstBacklogPage!: () => void;
      const backlogPageHold = new Promise<void>((r) => {
        releaseFirstBacklogPage = r;
      });
      let currentRev = 1;
      let initialPhaseDone = false;

      const allActivitySet = new Set<number>([...opts.bufferedSeqs, ...opts.overflowSeqs]);
      let serverMaxSeq = 1;
      for (const s of allActivitySet) {
        if (s > serverMaxSeq) serverMaxSeq = s;
      }
      const initialCapSeq = opts.initialBacklogMaxSeq ?? serverMaxSeq;
      const allowedViews = ["activity_only"];

      const makeAct = (seq: number) => ({
        id: `ev_bounds_${seq}`,
        seq,
        kind: "activity",
        ts: 200_000 + seq,
        payload: { toolName: "bash", summary: `Activity ${seq}`, suppressedFields: [] },
        redactions: { count: 0, categories: [] },
      });

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_only", includeRawStdout: false },
                disclosureRevision: currentRev,
                allowedGuestViews: allowedViews,
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const afterMatch = /afterSeq=(\d+)/.exec(url);
            const limitMatch = /limit=(\d+)/.exec(url);
            const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
            const limit = limitMatch ? Number(limitMatch[1]) : 500;
            if (currentRev === 1) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: afterSeq < 1 ? [makeAct(1)] : [],
                  nextCursor: 1,
                  disclosureLevel: "activity_only",
                  disclosure: { level: "activity_only", includeRawStdout: false },
                  disclosureRevision: 1,
                  allowedGuestViews: allowedViews,
                }),
              };
            }
            if (holdFirstBacklogPage && !backlogHeld && afterSeq === 0) {
              backlogHeld = true;
              await backlogPageHold;
            }
            const pageUpper = !initialPhaseDone ? initialCapSeq : serverMaxSeq;
            const start = Math.max(afterSeq + 1, opts.minRetainedSeq);
            const events = [];
            let scanEnd = afterSeq;
            for (let s = start; s <= pageUpper && events.length < limit; s += 1) {
              scanEnd = s;
              if (!allActivitySet.has(s)) {
                continue;
              }
              events.push(makeAct(s));
            }
            const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
            const hasMore = scanEnd < pageUpper && events.length === limit;
            if (!initialPhaseDone && !hasMore) {
              initialPhaseDone = true;
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events,
                nextCursor,
                hasMore,
                disclosureLevel: "activity_only",
                disclosure: { level: "activity_only", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: allowedViews,
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_r22_bounds", "tok_r22_bounds");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 20));

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      currentRev = 2;
      holdFirstBacklogPage = true;
      emitSse("disclosure", {
        level: "activity_only",
        allowedGuestViews: allowedViews,
        disclosureRevision: 2,
      });
      await new Promise((r) => setTimeout(r, 15));
      expect(backlogHeld).toBe(true);

      for (const seq of opts.bufferedSeqs) {
        emitSse("stream_event", makeAct(seq));
      }
      for (const seq of opts.overflowSeqs) {
        emitSse("stream_event", makeAct(seq));
      }

      releaseFirstBacklogPage();
      for (let i = 0; i < 80 && h.api.getState().disclosureResyncPending; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      return h;
    };

    const makeTailRuns = (startSeq: number, count: number, step: number): number[] => {
      const out: number[] = [];
      for (let i = 0; i < count; i += 1) {
        out.push(startSeq + i * step);
      }
      return out;
    };

    // (a1) Clustered lost events where proportional rounding would have rounded to 0 (Math.round(2 * 9 / 199) = 0)
    // and completely hidden the gap banner despite 2 actual lost events (1004, 1006).
    {
      const bufferedSeqs: number[] = [];
      for (let s = 2; s <= 809; s += 1) bufferedSeqs.push(s); // 808 events
      bufferedSeqs.push(1002); // +1 = 809 (endpoint 1002 covered)
      for (let s = 1012; s <= 1201; s += 1) bufferedSeqs.push(s); // +190 = 999 (190 interior slots covered)
      bufferedSeqs.push(1202); // +1 = 1,000 (endpoint 1202 covered)
      // Overflow compacts [1002, 1004, 1006, 1202] -> { lo: 1002, hi: 1202, count: 4 } (interiorCount = 2 in 1003..1201).
      // Backlog starts at minRetainedSeq=1203 (so 1004, 1006 are permanently lost!).
      // Uncovered interior is 1003..1011 (9 slots) out of 199 interior slots (190 covered).
      const overflowSeqs = [1002, 1004, 1006, 1202, ...makeTailRuns(1502, 515, 300)];
      const h = await runCompactedBoundsCase({
        bufferedSeqs,
        overflowSeqs,
        minRetainedSeq: 1203,
      });
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1003,
        toSeq: 1011,
        missingCount: null,
        minLost: 0,
        maxLost: 2,
        reason: "resync_overflow_gap",
      });
      const gapBar = h.getEl("g-gap-notice");
      expect(gapBar.classList.contains("hidden")).toBe(false);
      expect(gapBar.getAttribute("data-gap-from")).toBe("1003");
      expect(gapBar.getAttribute("data-gap-to")).toBe("1011");
      expect(gapBar.getAttribute("data-gap-count")).toBeNull();
      expect(gapBar.getAttribute("data-gap-min")).toBe("0");
      expect(gapBar.getAttribute("data-gap-max")).toBe("2");
      expect(gapBar.getAttribute("data-gap-certainty")).toBe("possible");
      const text = h.getEl("g-gap-notice-text").textContent;
      expect(text).toContain("seq 1003〜1011");
      expect(text).toContain("可能性があります");
      expect(text).toContain("最大2件欠落の可能性");
      expect(text).not.toContain("欠落しました");
    }

    // (a2) Same clustered lost events with uncovered endpoint 1002: proportional rounding would have rounded
    // the interior to 0 and claimed an exact 1-event loss despite 3 events (1002, 1004, 1006) being lost.
    // Exact bounds MUST report confirmed minLost=1 and possible maxLost=3.
    {
      const bufferedSeqs: number[] = [];
      for (let s = 2; s <= 810; s += 1) bufferedSeqs.push(s); // 809 events (1002 NOT covered!)
      for (let s = 1012; s <= 1201; s += 1) bufferedSeqs.push(s); // +190 = 999
      bufferedSeqs.push(1202); // +1 = 1,000
      const overflowSeqs = [1002, 1004, 1006, 1202, ...makeTailRuns(1502, 515, 300)];
      const h = await runCompactedBoundsCase({
        bufferedSeqs,
        overflowSeqs,
        minRetainedSeq: 1203,
      });
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1002,
        toSeq: 1011,
        missingCount: null,
        minLost: 1,
        maxLost: 3,
        reason: "resync_overflow_gap",
      });
      const gapBar = h.getEl("g-gap-notice");
      expect(gapBar.classList.contains("hidden")).toBe(false);
      expect(gapBar.getAttribute("data-gap-count")).toBeNull();
      expect(gapBar.getAttribute("data-gap-min")).toBe("1");
      expect(gapBar.getAttribute("data-gap-max")).toBe("3");
      expect(gapBar.getAttribute("data-gap-certainty")).toBe("bounded");
      const text = h.getEl("g-gap-notice-text").textContent;
      expect(text).toContain("seq 1002〜1011");
      expect(text).toContain("欠落しました");
      expect(text).toContain("少なくとも1件");
      expect(text).toContain("最大3件");
    }

    // (b) Clustered covered events where actual loss is 0 (minLost=0, maxLost=10), yet proportional
    // rounding (Math.round(10 * 19 / 99) = 2) would have falsely claimed a definite exact loss of 2!
    {
      const bufferedSeqs: number[] = [];
      for (let s = 2; s <= 919; s += 1) bufferedSeqs.push(s); // 918 events
      bufferedSeqs.push(1002); // +1 = 919 (endpoint 1002 covered)
      for (let s = 1003; s <= 1082; s += 1) bufferedSeqs.push(s); // +80 = 999 (80 interior slots covered)
      bufferedSeqs.push(1102); // +1 = 1,000 (endpoint 1102 covered)
      // All 10 interior events are clustered at 1004, 1006, ..., 1022 (ALL already covered in bufferedSeqs -> 0 actual loss!).
      // Compaction merges [1002, 1004..1022, 1102] -> { lo: 1002, hi: 1102, count: 12 } (interiorCount = 10 in 1003..1101).
      // Uncovered interior is 1083..1101 (19 slots) out of 99 interior slots (80 covered).
      const clusteredCovered = Array.from({ length: 10 }, (_, idx) => 1004 + idx * 2);
      const overflowSeqs = [1002, ...clusteredCovered, 1102, ...makeTailRuns(1402, 515, 300)];
      const h = await runCompactedBoundsCase({
        bufferedSeqs,
        overflowSeqs,
        minRetainedSeq: 1103,
      });
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1083,
        toSeq: 1101,
        missingCount: null,
        minLost: 0,
        maxLost: 10,
        reason: "resync_overflow_gap",
      });
      const gapBar = h.getEl("g-gap-notice");
      expect(gapBar.classList.contains("hidden")).toBe(false);
      expect(gapBar.getAttribute("data-gap-count")).toBeNull();
      expect(gapBar.getAttribute("data-gap-min")).toBe("0");
      expect(gapBar.getAttribute("data-gap-max")).toBe("10");
      expect(gapBar.getAttribute("data-gap-certainty")).toBe("possible");
      const text = h.getEl("g-gap-notice-text").textContent;
      expect(text).toContain("seq 1083〜1101");
      expect(text).toContain("可能性があります");
      expect(text).toContain("最大10件欠落の可能性");
      expect(text).not.toContain("欠落しました");
    }

    // (c1) Pigeonhole bounded confirmed+possible loss (0 < minLost < maxLost) with covered endpoints:
    // Compacted range [1002, 1052] has count=40 (interiorCount=38 across 49 interior slots 1003..1051).
    // Endpoints 1002, 1052 and 33 interior slots (1003..1035) are covered; 16 slots (1036..1051) are uncovered.
    // Pigeonhole bounds: minLost = max(0, 38 - 33) = 5, maxLost = min(38, 16) = 16.
    {
      const bufferedSeqs: number[] = [];
      for (let s = 2; s <= 966; s += 1) bufferedSeqs.push(s); // 965 events
      bufferedSeqs.push(1002); // +1 = 966
      for (let s = 1003; s <= 1035; s += 1) bufferedSeqs.push(s); // +33 = 999
      bufferedSeqs.push(1052); // +1 = 1000
      const interiorRun: number[] = [];
      for (let s = 1004; s <= 1041; s += 1) interiorRun.push(s); // 38 events
      const overflowSeqs = [1002, ...interiorRun, 1052, ...makeTailRuns(1352, 515, 300)];
      const h = await runCompactedBoundsCase({
        bufferedSeqs,
        overflowSeqs,
        minRetainedSeq: 1053,
      });
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1036,
        toSeq: 1051,
        missingCount: null,
        minLost: 5,
        maxLost: 16,
        reason: "resync_overflow_gap",
      });
      const gapBar = h.getEl("g-gap-notice");
      expect(gapBar.classList.contains("hidden")).toBe(false);
      expect(gapBar.getAttribute("data-gap-from")).toBe("1036");
      expect(gapBar.getAttribute("data-gap-to")).toBe("1051");
      expect(gapBar.getAttribute("data-gap-count")).toBeNull();
      expect(gapBar.getAttribute("data-gap-min")).toBe("5");
      expect(gapBar.getAttribute("data-gap-max")).toBe("16");
      expect(gapBar.getAttribute("data-gap-certainty")).toBe("bounded");
      const text = h.getEl("g-gap-notice-text").textContent;
      expect(text).toContain("seq 1036〜1051");
      expect(text).toContain("欠落しました");
      expect(text).toContain("少なくとも5件");
      expect(text).toContain("最大16件");
    }

    // (c2) Exact uncompacted loss (minLost === maxLost > 0): keeps exact banner wording and data-gap-count.
    {
      const bufferedSeqs: number[] = [];
      for (let s = 2; s <= 1001; s += 1) bufferedSeqs.push(s);
      const overflowSeqs = [1002, 1004, 1006, 1020];
      const h = await runCompactedBoundsCase({
        bufferedSeqs,
        overflowSeqs,
        minRetainedSeq: 1020,
      });
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1002,
        toSeq: 1006,
        missingCount: 3,
        minLost: 3,
        maxLost: 3,
        reason: "resync_overflow_gap",
      });
      const gapBar = h.getEl("g-gap-notice");
      expect(gapBar.classList.contains("hidden")).toBe(false);
      expect(gapBar.getAttribute("data-gap-count")).toBe("3");
      expect(gapBar.getAttribute("data-gap-min")).toBe("3");
      expect(gapBar.getAttribute("data-gap-max")).toBe("3");
      expect(gapBar.getAttribute("data-gap-certainty")).toBe("exact");
      const text = h.getEl("g-gap-notice-text").textContent;
      expect(text).toContain("seq 1002〜1006");
      expect(text).toContain("欠落しました");
      expect(text).toContain("3件");
      expect(text).not.toContain("少なくとも");
      expect(text).not.toContain("可能性");
    }

    // (d) Compacted range spanning BOTH pre-snapshot gap and catch-up gap must evaluate once without double-counting:
    // r = [1002, 1202] has count=5 (1002 covered, 1202 fetched in catch-up, interiorCount=3 across 1003..1201,
    // with 1012 retained in initial backlog). Combined uncovered interior across preGap (1003..1011) and catchUp (1013..1201)
    // is 198 slots, 1 slot (1012) covered -> minLost = max(0, 3 - 1) = 2, maxLost = min(3, 198) = 3 (NEVER 5!).
    {
      const bufferedSeqs: number[] = [];
      for (let s = 2; s <= 1000; s += 1) bufferedSeqs.push(s);
      bufferedSeqs.push(1002); // endpoint 1002 covered
      const overflowSeqs = [1002, 1004, 1006, 1012, 1202, ...makeTailRuns(1502, 515, 300)];
      const h = await runCompactedBoundsCase({
        bufferedSeqs,
        overflowSeqs,
        minRetainedSeq: 1012,
        initialBacklogMaxSeq: 1012,
      });
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1003,
        toSeq: 1201,
        missingCount: null,
        minLost: 2,
        maxLost: 3,
        reason: "resync_overflow_gap",
      });
      const gapBar = h.getEl("g-gap-notice");
      expect(gapBar.classList.contains("hidden")).toBe(false);
      expect(gapBar.getAttribute("data-gap-count")).toBeNull();
      expect(gapBar.getAttribute("data-gap-min")).toBe("2");
      expect(gapBar.getAttribute("data-gap-max")).toBe("3");
      expect(gapBar.getAttribute("data-gap-certainty")).toBe("bounded");
    }

    // (e) Control: when all slots of a compacted range are covered (maxLost === 0), no gap banner is shown.
    {
      const bufferedSeqs: number[] = [];
      for (let s = 2; s <= 950; s += 1) bufferedSeqs.push(s); // 949 events
      for (let s = 1002; s <= 1052; s += 1) bufferedSeqs.push(s); // +51 = 1,000 (entire [1002, 1052] covered)
      const overflowSeqs = [1002, 1004, 1006, 1052, ...makeTailRuns(1352, 515, 300)];
      const h = await runCompactedBoundsCase({
        bufferedSeqs,
        overflowSeqs,
        minRetainedSeq: 1053,
      });
      expect(h.api.getState().feedGapNotice).toBeNull();
      expect(h.getEl("g-gap-notice").classList.contains("hidden")).toBe(true);
    }
  });

  test("Astra pin-refresh rescan: rejects stale unique-match when a second candidate acquires the nonce or a candidate becomes unreadable during discovery await", async () => {
    tmpRoot = mkdtempSync(join(tmpdir(), "peekfeed-pin-refresh-rescan-"));
    const workspaceDir = join(tmpRoot, "workspace");
    mkdirSync(workspaceDir, { recursive: true, mode: 0o755 });
    writeFileSync(join(workspaceDir, "README.md"), "# synthetic\n");

    const claudeRec = (uuid: string, text: string) => ({
      type: "assistant",
      uuid,
      cwd: workspaceDir,
      timestamp: new Date().toISOString(),
      message: { role: "assistant", content: [{ type: "text", text }] },
    });
    const writeJsonl = (filePath: string, mtimeMs: number, ...records: unknown[]) => {
      mkdirSync(dirname(filePath), { recursive: true });
      writeFileSync(filePath, records.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
      const t = new Date(mtimeMs);
      utimesSync(filePath, t, t);
      return filePath;
    };
    const appendBindExec = (filePath: string, idPrefix: string, nonce: string, command: string) => {
      appendFileSync(
        filePath,
        JSON.stringify({
          type: "assistant",
          uuid: `${idPrefix}-call`,
          cwd: workspaceDir,
          timestamp: new Date().toISOString(),
          message: {
            role: "assistant",
            content: [{ type: "tool_use", id: `${idPrefix}-tu`, name: "Bash", input: { command } }],
          },
        }) +
          "\n" +
          JSON.stringify({
            type: "user",
            uuid: `${idPrefix}-res`,
            cwd: workspaceDir,
            timestamp: new Date().toISOString(),
            message: {
              role: "user",
              content: [{ type: "tool_result", tool_use_id: `${idPrefix}-tu`, content: nonce }],
            },
          }) +
          "\n",
      );
    };

    let fakeNow = Date.now();
    let onDiscover: (() => void) | null = null;
    let discoverHookCalls = 0;

    const discoverOptions = {
      claudeProjectsDir: join(tmpRoot, "claude-case-a"),
      codexSessionsDir: join(tmpRoot, "empty-codex"),
      antigravityBrainDir: join(tmpRoot, "empty-ag"),
      includeDefaultAgentDirs: false,
    };

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      renderHtml: renderLauncherPickerHtml,
      disableControlFile: true,
      consentConfigDir: join(tmpRoot, "consents"),
      pinTtlMs: 200,
      bindTtlMs: 500,
      now: () => fakeNow,
      discoverOptions,
      discoverSessionsFn: async (opts) => {
        const result = await discoverSessions(opts);
        const hook = onDiscover;
        onDiscover = null;
        if (hook) {
          discoverHookCalls += 1;
          hook();
        }
        return result;
      },
    });
    activeLauncher = launcher;
    const addr = await launcher.start();

    const bootRes = await fetch(`${addr.localUrl}/api/launcher/bootstrap`, {
      method: "POST",
      headers: {
        Origin: addr.localUrl,
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ bootstrap: addr.bootstrapToken }),
    });
    const boot = (await bootRes.json()) as { sessionBearer: string };
    const getHeaders = {
      Origin: addr.localUrl,
      "Sec-Fetch-Site": "same-origin",
      Authorization: `Bearer ${boot.sessionBearer}`,
    };
    const postHeaders = { ...getHeaders, "Content-Type": "application/json" };

    const setupPair = (caseName: string) => {
      const dir = join(tmpRoot!, `claude-${caseName}`);
      discoverOptions.claudeProjectsDir = dir;
      const s1 = writeJsonl(join(dir, "proj", "s1.jsonl"), fakeNow, claudeRec(`${caseName}-1`, `${caseName} Session One`));
      const s2 = writeJsonl(join(dir, "proj", "s2.jsonl"), fakeNow - 2_000, claudeRec(`${caseName}-2`, `${caseName} Session Two`));
      return { s1, s2 };
    };

    // Case A: First-match pin refresh where second original candidate acquires the same nonce DURING discovery await
    {
      const { s1, s2 } = setupPair("case-a");
      const sessRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes.status).toBe(200);
      const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({}),
      });
      expect(bindRes.status).toBe(200);
      const bind = (await bindRes.json()) as { nonce: string; command: string };
      appendBindExec(s1, "case-a-s1", bind.nonce, bind.command);

      // Expire the snapshot pin while keeping the bind nonce valid so the poll awaits refreshSessionsSnapshot().
      fakeNow += 250;
      const beforeCalls = discoverHookCalls;
      onDiscover = () => {
        appendBindExec(s2, "case-a-s2", bind.nonce, bind.command);
      };

      const pollRes = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(discoverHookCalls).toBe(beforeCalls + 1);
      expect(pollRes.status).toBe(409);
      expect(await pollRes.json()).toMatchObject({ error: "ambiguous_bind_nonce" });

      // Nonce must be evicted (never cached as matched).
      const followUp = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(followUp.status).toBe(404);
    }

    // Case B: First-match pin refresh where an original candidate becomes unreadable DURING discovery await
    {
      const { s1, s2 } = setupPair("case-b");
      const sessRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes.status).toBe(200);
      const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({}),
      });
      expect(bindRes.status).toBe(200);
      const bind = (await bindRes.json()) as { nonce: string; command: string };
      appendBindExec(s1, "case-b-s1", bind.nonce, bind.command);

      fakeNow += 250;
      const beforeCalls = discoverHookCalls;
      onDiscover = () => {
        unlinkSync(s2);
      };

      const pollRes = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(discoverHookCalls).toBe(beforeCalls + 1);
      expect(pollRes.status).toBe(409);
      expect(await pollRes.json()).toMatchObject({ error: "incomplete_bind_scan" });

      const followUp = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(followUp.status).toBe(404);
    }

    // Case C: Cached-match retry pin refresh where second original candidate acquires the same nonce DURING discovery await
    {
      const { s1, s2 } = setupPair("case-c");
      const sessRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes.status).toBe(200);
      const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({}),
      });
      expect(bindRes.status).toBe(200);
      const bind = (await bindRes.json()) as { nonce: string; command: string };
      appendBindExec(s1, "case-c-s1", bind.nonce, bind.command);

      // First poll succeeds and caches record.matched
      const firstPoll = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(firstPoll.status).toBe(200);
      expect(await firstPoll.json()).toMatchObject({ status: "matched", matched: true });

      // Expire pin before retry poll so retry awaits refreshSessionsSnapshot()
      fakeNow += 250;
      const beforeCalls = discoverHookCalls;
      onDiscover = () => {
        appendBindExec(s2, "case-c-s2", bind.nonce, bind.command);
      };

      const retryRes = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(discoverHookCalls).toBe(beforeCalls + 1);
      expect(retryRes.status).toBe(409);
      expect(await retryRes.json()).toMatchObject({ error: "ambiguous_bind_nonce" });

      const followUp = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(followUp.status).toBe(404);
    }

    // Case D: Cached-match retry pin refresh where an original candidate becomes unreadable DURING discovery await
    {
      const { s1, s2 } = setupPair("case-d");
      const sessRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes.status).toBe(200);
      const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({}),
      });
      expect(bindRes.status).toBe(200);
      const bind = (await bindRes.json()) as { nonce: string; command: string };
      appendBindExec(s1, "case-d-s1", bind.nonce, bind.command);

      const firstPoll = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(firstPoll.status).toBe(200);
      expect(await firstPoll.json()).toMatchObject({ status: "matched", matched: true });

      fakeNow += 250;
      const beforeCalls = discoverHookCalls;
      onDiscover = () => {
        unlinkSync(s2);
      };

      const retryRes = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(discoverHookCalls).toBe(beforeCalls + 1);
      expect(retryRes.status).toBe(409);
      expect(await retryRes.json()).toMatchObject({ error: "incomplete_bind_scan" });

      const followUp = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(followUp.status).toBe(404);
    }

    // Case E: Control — clean pin refresh during discovery await still returns 200 matched with refreshed pin
    {
      const { s1 } = setupPair("case-e");
      const sessRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes.status).toBe(200);
      const snap = (await sessRes.json()) as {
        snapshotId: string;
        sessions: Array<{ pin: string; title: string }>;
      };
      const oldPin = (snap.sessions.find((s) => s.title.includes("case-e Session One")) ?? snap.sessions[0]!).pin;

      const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({}),
      });
      expect(bindRes.status).toBe(200);
      const bind = (await bindRes.json()) as { nonce: string; command: string };
      appendBindExec(s1, "case-e-s1", bind.nonce, bind.command);

      fakeNow += 250;
      const beforeCalls = discoverHookCalls;
      onDiscover = () => {};

      const pollRes = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(discoverHookCalls).toBe(beforeCalls + 1);
      expect(pollRes.status).toBe(200);
      const pollBody = (await pollRes.json()) as {
        status: string;
        matched: boolean;
        pin: string;
        pinRefreshed?: boolean;
      };
      expect(pollBody.status).toBe("matched");
      expect(pollBody.matched).toBe(true);
      expect(pollBody.pinRefreshed).toBe(true);
      expect(pollBody.pin).not.toBe(oldPin);
    }
  });

  test("Astra bind scan TOCTOU: concurrent append to earlier candidate during later candidate read never returns 200 matched", async () => {
    tmpRoot = mkdtempSync(join(tmpdir(), "peekfeed-bind-scan-toctou-"));
    const workspaceDir = join(tmpRoot, "workspace");
    mkdirSync(workspaceDir, { recursive: true, mode: 0o755 });
    writeFileSync(join(workspaceDir, "README.md"), "# synthetic\n");

    const claudeRec = (uuid: string, text: string) => ({
      type: "assistant",
      uuid,
      cwd: workspaceDir,
      timestamp: new Date().toISOString(),
      message: { role: "assistant", content: [{ type: "text", text }] },
    });
    const writeJsonl = (filePath: string, mtimeMs: number, ...records: unknown[]) => {
      mkdirSync(dirname(filePath), { recursive: true });
      writeFileSync(filePath, records.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
      const t = new Date(mtimeMs);
      utimesSync(filePath, t, t);
      return filePath;
    };
    const appendBindExec = (filePath: string, idPrefix: string, nonce: string, command: string) => {
      appendFileSync(
        filePath,
        JSON.stringify({
          type: "assistant",
          uuid: `${idPrefix}-call`,
          cwd: workspaceDir,
          timestamp: new Date().toISOString(),
          message: {
            role: "assistant",
            content: [{ type: "tool_use", id: `${idPrefix}-tu`, name: "Bash", input: { command } }],
          },
        }) +
          "\n" +
          JSON.stringify({
            type: "user",
            uuid: `${idPrefix}-res`,
            cwd: workspaceDir,
            timestamp: new Date().toISOString(),
            message: {
              role: "user",
              content: [{ type: "tool_result", tool_use_id: `${idPrefix}-tu`, content: nonce }],
            },
          }) +
          "\n",
      );
    };

    let fakeNow = Date.now();
    let targetSuffix = "";
    let onTargetRead: (() => void) | null = null;
    let onDiscoverHook: (() => void) | null = null;
    let targetReadCount = 0;
    const targetFds = new Set<number>();

    const discoverOptions = {
      claudeProjectsDir: join(tmpRoot, "claude-toctou-a"),
      codexSessionsDir: join(tmpRoot, "empty-codex"),
      antigravityBrainDir: join(tmpRoot, "empty-ag"),
      includeDefaultAgentDirs: false,
    };

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      renderHtml: renderLauncherPickerHtml,
      disableControlFile: true,
      consentConfigDir: join(tmpRoot, "consents"),
      pinTtlMs: 200,
      bindTtlMs: 500,
      now: () => fakeNow,
      discoverOptions,
      discoverSessionsFn: async (opts) => {
        const result = await discoverSessions(opts);
        const hook = onDiscoverHook;
        onDiscoverHook = null;
        hook?.();
        return result;
      },
      bindScanFsOps: {
        openSync: ((p, flags, mode) => {
          const fd = openSync(p, flags, mode);
          if (targetSuffix && String(p).endsWith(targetSuffix)) {
            targetFds.add(fd);
          }
          return fd;
        }) as typeof openSync,
        readSync: ((fd, buf, offset, length, position) => {
          if (targetFds.has(fd)) {
            targetReadCount += 1;
            onTargetRead?.();
          }
          return readSync(fd, buf, offset, length, position);
        }) as typeof readSync,
        closeSync: ((fd) => {
          targetFds.delete(fd);
          closeSync(fd);
        }) as typeof closeSync,
      },
    });
    activeLauncher = launcher;
    const addr = await launcher.start();

    const bootRes = await fetch(`${addr.localUrl}/api/launcher/bootstrap`, {
      method: "POST",
      headers: {
        Origin: addr.localUrl,
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ bootstrap: addr.bootstrapToken }),
    });
    const boot = (await bootRes.json()) as { sessionBearer: string };
    const getHeaders = {
      Origin: addr.localUrl,
      "Sec-Fetch-Site": "same-origin",
      Authorization: `Bearer ${boot.sessionBearer}`,
    };
    const postHeaders = { ...getHeaders, "Content-Type": "application/json" };

    // s1 is newer than s2, so candidate scan order is strictly [s1, s2].
    // Only s2 initially contains the nonce; the hook appends to earlier candidate s1 while s2 is read.
    const setupPair = (caseName: string) => {
      const dir = join(tmpRoot!, `claude-${caseName}`);
      discoverOptions.claudeProjectsDir = dir;
      const s1 = writeJsonl(join(dir, "proj", `${caseName}-s1.jsonl`), fakeNow, claudeRec(`${caseName}-1`, `${caseName} One`));
      const s2 = writeJsonl(
        join(dir, "proj", `${caseName}-s2.jsonl`),
        fakeNow - 2_000,
        claudeRec(`${caseName}-2`, `${caseName} Two`),
      );
      return { s1, s2, s2Suffix: `${caseName}-s2.jsonl` };
    };

    // Case A: Concurrent nonce append to earlier candidate c1 while c2 is read -> retry detects ambiguity (409 ambiguous_bind_nonce)
    {
      const { s1, s2, s2Suffix } = setupPair("toctou-a");
      const sessRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes.status).toBe(200);
      const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({}),
      });
      expect(bindRes.status).toBe(200);
      const bind = (await bindRes.json()) as { nonce: string; command: string };
      appendBindExec(s2, "toctou-a-s2", bind.nonce, bind.command);

      const s1FdBefore = openSync(s1, 0);
      const s1StatBefore = fstatSync(s1FdBefore);
      closeSync(s1FdBefore);
      let appended = false;
      targetSuffix = s2Suffix;
      targetReadCount = 0;
      onTargetRead = () => {
        if (!appended) {
          appended = true;
          appendBindExec(s1, "toctou-a-s1", bind.nonce, bind.command);
        }
      };

      const pollRes = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      onTargetRead = null;
      targetSuffix = "";

      const s1FdAfter = openSync(s1, 0);
      const s1StatAfter = fstatSync(s1FdAfter);
      closeSync(s1FdAfter);
      expect(appended).toBe(true);
      expect(s1StatAfter.dev).toBe(s1StatBefore.dev);
      expect(s1StatAfter.ino).toBe(s1StatBefore.ino);
      expect(s1StatAfter.size).toBeGreaterThan(s1StatBefore.size);
      expect(targetReadCount).toBeGreaterThanOrEqual(2);
      expect(pollRes.status).toBe(409);
      expect(await pollRes.json()).toMatchObject({ error: "ambiguous_bind_nonce" });

      const followUp = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(followUp.status).toBe(404);
    }

    // Case B: Earlier candidate keeps changing on every scan pass -> bounded retries exhaust and return 409 incomplete_bind_scan
    {
      const { s1, s2, s2Suffix } = setupPair("toctou-b");
      const sessRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes.status).toBe(200);
      const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({}),
      });
      expect(bindRes.status).toBe(200);
      const bind = (await bindRes.json()) as { nonce: string; command: string };
      appendBindExec(s2, "toctou-b-s2", bind.nonce, bind.command);

      let mutCount = 0;
      targetSuffix = s2Suffix;
      targetReadCount = 0;
      onTargetRead = () => {
        mutCount += 1;
        appendFileSync(s1, JSON.stringify(claudeRec(`toctou-b-noise-${mutCount}`, `noise ${mutCount}`)) + "\n");
      };

      const pollRes = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      onTargetRead = null;
      targetSuffix = "";

      expect(mutCount).toBe(3); // 1 initial pass + 2 bounded retries
      expect(pollRes.status).toBe(409);
      expect(await pollRes.json()).toMatchObject({ error: "incomplete_bind_scan" });

      const followUp = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      expect(followUp.status).toBe(404);
    }

    // Case C: Concurrent nonce append to earlier candidate during post-refresh rescan in resolveUsableBindCandidate
    {
      const { s1, s2, s2Suffix } = setupPair("toctou-c");
      const sessRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes.status).toBe(200);
      const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({}),
      });
      expect(bindRes.status).toBe(200);
      const bind = (await bindRes.json()) as { nonce: string; command: string };
      appendBindExec(s2, "toctou-c-s2", bind.nonce, bind.command);

      // Expire pin (200ms) while nonce stays valid (500ms) so initial scan passes, then refreshSessionsSnapshot runs,
      // and then post-refresh rescan hits our concurrent append hook while reading s2.
      fakeNow += 250;
      let appendedDuringPostRefresh = false;
      onDiscoverHook = () => {
        targetSuffix = s2Suffix;
        targetReadCount = 0;
        onTargetRead = () => {
          if (!appendedDuringPostRefresh) {
            appendedDuringPostRefresh = true;
            appendBindExec(s1, "toctou-c-s1", bind.nonce, bind.command);
          }
        };
      };

      const pollRes = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      onTargetRead = null;
      targetSuffix = "";

      expect(appendedDuringPostRefresh).toBe(true);
      expect(targetReadCount).toBeGreaterThanOrEqual(2);
      expect(pollRes.status).toBe(409);
      expect(await pollRes.json()).toMatchObject({ error: "ambiguous_bind_nonce" });
    }

    // Case D: Continuous appends during post-refresh rescan exhaust retries -> 409 incomplete_bind_scan
    {
      const { s1, s2, s2Suffix } = setupPair("toctou-d");
      const sessRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes.status).toBe(200);
      const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({}),
      });
      expect(bindRes.status).toBe(200);
      const bind = (await bindRes.json()) as { nonce: string; command: string };
      appendBindExec(s2, "toctou-d-s2", bind.nonce, bind.command);

      fakeNow += 250;
      let postRefreshMutCount = 0;
      onDiscoverHook = () => {
        targetSuffix = s2Suffix;
        targetReadCount = 0;
        onTargetRead = () => {
          postRefreshMutCount += 1;
          appendFileSync(
            s1,
            JSON.stringify(claudeRec(`toctou-d-noise-${postRefreshMutCount}`, `noise ${postRefreshMutCount}`)) + "\n",
          );
        };
      };

      const pollRes = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      onTargetRead = null;
      targetSuffix = "";

      expect(postRefreshMutCount).toBe(3);
      expect(pollRes.status).toBe(409);
      expect(await pollRes.json()).toMatchObject({ error: "incomplete_bind_scan" });
    }

    // Case E: Control — one-off benign non-nonce append to c1 during pass 1 succeeds cleanly on retry (200 matched)
    {
      const { s1, s2, s2Suffix } = setupPair("toctou-e");
      const sessRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes.status).toBe(200);
      const bindRes = await fetch(`${addr.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({}),
      });
      expect(bindRes.status).toBe(200);
      const bind = (await bindRes.json()) as { nonce: string; command: string };
      appendBindExec(s2, "toctou-e-s2", bind.nonce, bind.command);

      let appendedOnce = false;
      targetSuffix = s2Suffix;
      targetReadCount = 0;
      onTargetRead = () => {
        if (!appendedOnce) {
          appendedOnce = true;
          appendFileSync(s1, JSON.stringify(claudeRec("toctou-e-benign", "ordinary assistant line")) + "\n");
        }
      };

      const pollRes = await fetch(`${addr.localUrl}/api/launcher/bind/${encodeURIComponent(bind.nonce)}`, {
        headers: getHeaders,
      });
      onTargetRead = null;
      targetSuffix = "";

      expect(appendedOnce).toBe(true);
      expect(targetReadCount).toBe(2); // pass 1 detected stamp drift, pass 2 stabilized
      expect(pollRes.status).toBe(200);
      const pollBody = (await pollRes.json()) as { status: string; matched: boolean; id: string };
      expect(pollBody.status).toBe("matched");
      expect(pollBody.matched).toBe(true);
    }
  });

  test("Astra overflow range duplicates: duplicate interior observations in compacted range never falsely mark exact or report false exact loss", async () => {
    // 1. Direct unit check on addSeqToOverflowRanges:
    //    513 sparse observations compact [1, 1] and [5, 5] into [1, 5], then seq=2 is observed 3 times.
    {
      const h = createGuestHarness({
        fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({}) }),
      });
      const ranges: Array<{ lo: number; hi: number; count: number; maxCount?: number; exact: boolean }> = [];
      h.api.addSeqToOverflowRanges(ranges, 1);
      h.api.addSeqToOverflowRanges(ranges, 5);
      for (let i = 1; i <= 511; i += 1) {
        h.api.addSeqToOverflowRanges(ranges, i * 100);
      }
      expect(ranges.length).toBe(512);
      expect(ranges[0]).toEqual({ lo: 1, hi: 5, count: 2, maxCount: 2, exact: false });

      // Observe seq 2 three times (plus extra replays): MUST NOT increment guaranteed-distinct count past 3
      // and MUST NEVER flip [1, 5] to exact=true.
      h.api.addSeqToOverflowRanges(ranges, 2);
      expect(ranges[0]).toEqual({ lo: 1, hi: 5, count: 3, maxCount: 3, exact: false });

      h.api.addSeqToOverflowRanges(ranges, 2);
      expect(ranges[0]).toEqual({ lo: 1, hi: 5, count: 3, maxCount: 4, exact: false });

      h.api.addSeqToOverflowRanges(ranges, 2);
      expect(ranges[0]).toEqual({ lo: 1, hi: 5, count: 3, maxCount: 5, exact: false });

      for (let extra = 0; extra < 10; extra += 1) {
        h.api.addSeqToOverflowRanges(ranges, 2);
      }
      expect(ranges[0]).toEqual({ lo: 1, hi: 5, count: 3, maxCount: 5, exact: false });

      // Pre-merged interior case: compacting {1}, {3}, {5} into [1, 5] (count=3, maxCount=3),
      // then replaying interior seq 3 twice MUST keep count=3 and exact=false.
      const preMerged: Array<{ lo: number; hi: number; count: number; maxCount?: number; exact: boolean }> = [];
      h.api.addSeqToOverflowRanges(preMerged, 1);
      h.api.addSeqToOverflowRanges(preMerged, 3);
      h.api.addSeqToOverflowRanges(preMerged, 5);
      for (let i = 1; i <= 511; i += 1) {
        h.api.addSeqToOverflowRanges(preMerged, i * 100);
      }
      expect(preMerged.length).toBe(512);
      expect(preMerged[0]).toEqual({ lo: 1, hi: 5, count: 3, maxCount: 3, exact: false });
      h.api.addSeqToOverflowRanges(preMerged, 3);
      h.api.addSeqToOverflowRanges(preMerged, 3);
      expect(preMerged[0]).toEqual({ lo: 1, hi: 5, count: 3, maxCount: 5, exact: false });

      // Legitimate single-interior-slot case: [1, 3] has only one interior integer (2), so observing 2 once IS exact.
      const singleSlot: Array<{ lo: number; hi: number; count: number; maxCount?: number; exact: boolean }> = [];
      h.api.addSeqToOverflowRanges(singleSlot, 1);
      h.api.addSeqToOverflowRanges(singleSlot, 3);
      for (let i = 1; i <= 511; i += 1) {
        h.api.addSeqToOverflowRanges(singleSlot, i * 100);
      }
      expect(singleSlot[0]).toEqual({ lo: 1, hi: 3, count: 2, maxCount: 2, exact: false });
      h.api.addSeqToOverflowRanges(singleSlot, 2);
      expect(singleSlot[0]).toEqual({ lo: 1, hi: 3, count: 3, maxCount: 3, exact: true });
    }

    // 2. End-to-end SSE overflow resync test:
    //    513 sparse overflow observations compact [1002, 1006] into one range, followed by seq 1003 observed 3 times.
    const runDuplicateOverflowResync = async (opts: { include1003InBuffer: boolean }) => {
      let holdFirstBacklogPage = false;
      let backlogHeld = false;
      let releaseFirstBacklogPage!: () => void;
      const backlogPageHold = new Promise<void>((r) => {
        releaseFirstBacklogPage = r;
      });
      let currentRev = 1;
      const allowedViews = ["activity_only"];
      const bufferedSeqs: number[] = [];
      if (opts.include1003InBuffer) {
        for (let s = 2; s <= 1000; s += 1) bufferedSeqs.push(s); // 999 events
        bufferedSeqs.push(1003); // +1 = 1,000 (covers 1003!)
      } else {
        for (let s = 2; s <= 1001; s += 1) bufferedSeqs.push(s); // 1,000 events
      }
      const tailSparse: number[] = [];
      for (let i = 1; i <= 511; i += 1) {
        tailSparse.push(1100 + i * 100);
      }
      // 513 sparse observations (1002, 1006, plus 511 sparse tail seqs) compact [1002, 1006],
      // then duplicate interior seq 1003 arrives 3 times!
      const overflowSeqs = [1002, 1006, ...tailSparse, 1003, 1003, 1003];
      const allActivitySet = new Set<number>([1, ...bufferedSeqs, ...overflowSeqs]);
      const serverMaxSeq = Math.max(...allActivitySet);
      const minRetainedSeq = 1100;

      const makeAct = (seq: number) => ({
        id: `dup-ev-${seq}`,
        seq,
        ts: 1000 + seq,
        kind: "activity",
        payload: { toolName: "bash", summary: `Activity ${seq}`, suppressedFields: [] },
        redactions: { count: 0, categories: [] },
      });

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                disclosure: { level: "activity_only", includeRawStdout: false },
                disclosureRevision: currentRev,
                allowedGuestViews: allowedViews,
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            const afterMatch = /afterSeq=(\d+)/.exec(url);
            const limitMatch = /limit=(\d+)/.exec(url);
            const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
            const limit = limitMatch ? Number(limitMatch[1]) : 500;
            if (currentRev === 1) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  events: afterSeq < 1 ? [makeAct(1)] : [],
                  nextCursor: 1,
                  disclosureLevel: "activity_only",
                  disclosure: { level: "activity_only", includeRawStdout: false },
                  disclosureRevision: 1,
                  allowedGuestViews: allowedViews,
                }),
              };
            }
            if (holdFirstBacklogPage && !backlogHeld && afterSeq === 0) {
              backlogHeld = true;
              await backlogPageHold;
            }
            const start = Math.max(afterSeq + 1, minRetainedSeq);
            const events = [];
            let scanEnd = afterSeq;
            for (let s = start; s <= serverMaxSeq && events.length < limit; s += 1) {
              scanEnd = s;
              if (!allActivitySet.has(s)) continue;
              events.push(makeAct(s));
            }
            const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
            const hasMore = scanEnd < serverMaxSeq && events.length === limit;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events,
                nextCursor,
                hasMore,
                disclosureLevel: "activity_only",
                disclosure: { level: "activity_only", includeRawStdout: false },
                disclosureRevision: 2,
                allowedGuestViews: allowedViews,
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });

      h.api.setGuestAuth("g_dup_ov", "tok_dup_ov");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 20));

      const es = h.createdEventSources[0]!;
      const emitSse = (type: string, data: unknown) => {
        const fns = es.listeners.get(type) ?? [];
        for (const fn of fns) fn({ data: JSON.stringify(data) });
      };

      currentRev = 2;
      holdFirstBacklogPage = true;
      emitSse("disclosure", {
        level: "activity_only",
        allowedGuestViews: allowedViews,
        disclosureRevision: 2,
      });
      await new Promise((r) => setTimeout(r, 15));
      expect(backlogHeld).toBe(true);

      for (const seq of bufferedSeqs) {
        emitSse("stream_event", makeAct(seq));
      }
      for (const seq of overflowSeqs) {
        emitSse("stream_event", makeAct(seq));
      }

      releaseFirstBacklogPage();
      for (let i = 0; i < 80 && h.api.getState().disclosureResyncPending; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }
      expect(h.api.getState().disclosureResyncPending).toBe(false);
      return h;
    };

    // Case A: [1002, 1006] uncovered, true distinct lost events = {1002, 1003, 1006} (3).
    // Must report conservative bounds [3, 5] (bounded), NEVER exact 5!
    {
      const h = await runDuplicateOverflowResync({ include1003InBuffer: false });
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1002,
        toSeq: 1006,
        missingCount: null,
        minLost: 3,
        maxLost: 5,
        reason: "resync_overflow_gap",
      });
      const gapBar = h.getEl("g-gap-notice");
      expect(gapBar.classList.contains("hidden")).toBe(false);
      expect(gapBar.getAttribute("data-gap-certainty")).toBe("bounded");
      expect(gapBar.getAttribute("data-gap-count")).toBeNull();
      expect(gapBar.getAttribute("data-gap-min")).toBe("3");
      expect(gapBar.getAttribute("data-gap-max")).toBe("5");
      const text = h.getEl("g-gap-notice-text").textContent;
      expect(text).toContain("少なくとも3件");
      expect(text).toContain("最大5件");
    }

    // Case B: seq 1003 was already covered in buffer, so true lost events = {1002, 1006} (2)
    // and 1004..1005 never existed. Must report bounded [2, 4], NEVER false exact 4!
    {
      const h = await runDuplicateOverflowResync({ include1003InBuffer: true });
      expect(h.api.getState().feedGapNotice).toEqual({
        fromSeq: 1002,
        toSeq: 1006,
        missingCount: null,
        minLost: 2,
        maxLost: 4,
        reason: "resync_overflow_gap",
      });
      const gapBar = h.getEl("g-gap-notice");
      expect(gapBar.classList.contains("hidden")).toBe(false);
      expect(gapBar.getAttribute("data-gap-certainty")).toBe("bounded");
      expect(gapBar.getAttribute("data-gap-count")).toBeNull();
      expect(gapBar.getAttribute("data-gap-min")).toBe("2");
      expect(gapBar.getAttribute("data-gap-max")).toBe("4");
    }
  });

  test("Astra PR19-1: stalled live-adjust POST times out, reconciles server-applied state, releases isBusy, and allows Stop Share", async () => {
    const html = renderLauncherPickerHtml({
      bootstrapMode: true,
      workspaceName: "live-adjust-timeout-ws",
      tunnelAvailable: false,
    });

    // Case 1: Live-adjust disclosure POST headers stall AFTER server already applied the change
    {
      let serverDisclosure = "activity_plus_chat";
      let serverActive = true;
      let activeCalls = 0;
      let stopCalls = 0;
      let mutationSignal: AbortSignal | undefined;
      const initialExpiresAt = Date.now() + 3_600_000;

      const makeShare = () => ({
        shareId: "shr_stall_1",
        title: "Synthetic Live Session",
        agent: "claude",
        disclosureLevel: serverDisclosure,
        admissionMode: "manual",
        localUrl: "http://127.0.0.1:4321/s/stall-1",
        shareUrl: "http://127.0.0.1:4321/s/stall-1",
        hostUiUrl: "http://127.0.0.1:4321/host/stall-1",
        expiresAt: initialExpiresAt,
        pendingKnocks: [],
      });

      const h = createPickerHarness({
        html,
        hash: "#bootstrap=boot_stall_1",
        useFakeTimeouts: true,
        fetchImpl: async (url, init) => {
          if (url === "/api/launcher/bootstrap") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ sessionBearer: "bearer_stall_1", expiresAt: Date.now() + 600_000 }),
            };
          }
          if (url === "/api/launcher/sessions") {
            return { ok: true, status: 200, json: async () => ({ sessions: [], ambiguous: false }) };
          }
          if (url === "/api/launcher/consents") {
            return { ok: true, status: 200, json: async () => ({ consents: [] }) };
          }
          if (url === "/api/launcher/active") {
            activeCalls += 1;
            return {
              ok: true,
              status: 200,
              json: async () => (serverActive ? { active: true, share: makeShare(), pendingKnocks: [] } : { active: false }),
            };
          }
          if (url === "/api/host/shares/shr_stall_1/disclosure") {
            const parsed = JSON.parse(String(init?.body ?? "{}")) as { level?: string };
            // Server applies the change, then response headers stall indefinitely
            if (parsed.level) serverDisclosure = parsed.level;
            mutationSignal = init?.signal ?? undefined;
            return await new Promise<never>(() => {});
          }
          if (url === "/api/host/shares/shr_stall_1/stop") {
            stopCalls += 1;
            serverActive = false;
            return { ok: true, status: 200, json: async () => ({ ok: true }) };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      for (let i = 0; i < 20 && activeCalls < 1; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(h.api.getState().authState).toBe("ready");
      expect(h.api.getState().activeShare?.disclosureLevel).toBe("activity_plus_chat");
      expect(h.api.getState().isBusy).toBe(false);

      // Click [data-level="activity_only"] -> starts live-adjust POST which stalls
      const activeCallsBefore = activeCalls;
      const lvlBtn = makeFakeEl("button");
      lvlBtn.setAttribute("data-level", "activity_only");
      h.dispatchDocClick(lvlBtn);
      await Promise.resolve();
      await Promise.resolve();

      expect(h.api.getState().isBusy).toBe(true);
      expect(h.getEl("btn-stop-share").disabled).toBe(true);
      expect(mutationSignal).toBeDefined();
      expect(mutationSignal!.aborted).toBe(false);

      // Periodic 10s tick skips reconciliation while mutation is still in flight
      const tick = h.intervalCallbacks.find((c) => c.ms === 10000);
      expect(tick).toBeDefined();
      tick!.fn();
      await new Promise((r) => setTimeout(r, 15));
      expect(activeCalls).toBe(activeCallsBefore);

      // Mutation deadline fires -> aborts stalled POST, reconciles server state, clears isBusy
      const timeoutEntries = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 8000);
      expect(timeoutEntries.length).toBe(1);
      const [tid, timeoutEntry] = timeoutEntries[0]!;
      h.timeoutCallbacks.delete(tid);
      timeoutEntry.fn();

      for (let i = 0; i < 30 && h.api.getState().isBusy; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }

      expect(mutationSignal!.aborted).toBe(true);
      expect(h.api.getState().isBusy).toBe(false);
      expect(h.getEl("btn-stop-share").disabled).toBe(false);
      expect(activeCalls).toBeGreaterThan(activeCallsBefore);
      expect(h.api.getState().activeShare?.disclosureLevel).toBe("activity_only");
      expect(h.api.getState().selectedOptions.level).toBe("activity_only");
      // Banner accurately reports reconciled server application (info, not error claiming failure)
      expect(h.getEl("status-banner").classList.contains("hidden")).toBe(false);
      expect(h.getEl("status-banner").classList.contains("info")).toBe(true);
      expect(h.getEl("status-banner-text").textContent).toContain("反映されていました");

      // Periodic refresh works again now that isBusy cleared
      const activeBeforeTick = activeCalls;
      tick!.fn();
      for (let i = 0; i < 20 && activeCalls === activeBeforeTick; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(activeCalls).toBeGreaterThan(activeBeforeTick);

      // Stop Share works cleanly after recovery
      h.getEl("btn-stop-share").click();
      for (let i = 0; i < 20 && stopCalls < 1; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      await new Promise((r) => setTimeout(r, 15));
      expect(stopCalls).toBe(1);
      expect(h.api.getState().activeShare).toBeNull();
      expect(h.api.getState().isBusy).toBe(false);
    }

    // Case 2: Stalled admission POST where server did NOT apply the change -> reconciles old state & reports error
    {
      let activeCalls = 0;
      let stopCalls = 0;
      const h = createPickerHarness({
        html,
        hash: "#bootstrap=boot_stall_2",
        useFakeTimeouts: true,
        fetchImpl: async (url) => {
          if (url === "/api/launcher/bootstrap") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ sessionBearer: "bearer_stall_2", expiresAt: Date.now() + 600_000 }),
            };
          }
          if (url === "/api/launcher/sessions") {
            return { ok: true, status: 200, json: async () => ({ sessions: [], ambiguous: false }) };
          }
          if (url === "/api/launcher/consents") {
            return { ok: true, status: 200, json: async () => ({ consents: [] }) };
          }
          if (url === "/api/launcher/active") {
            activeCalls += 1;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                active: true,
                share: {
                  shareId: "shr_stall_2",
                  title: "Synthetic Session 2",
                  agent: "claude",
                  disclosureLevel: "activity_plus_chat",
                  admissionMode: "manual",
                  expiresAt: Date.now() + 3_600_000,
                  pendingKnocks: [],
                },
                pendingKnocks: [],
              }),
            };
          }
          if (url === "/api/host/shares/shr_stall_2/admission") {
            return await new Promise<never>(() => {});
          }
          if (url === "/api/host/shares/shr_stall_2/stop") {
            stopCalls += 1;
            return { ok: true, status: 200, json: async () => ({ ok: true }) };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      for (let i = 0; i < 20 && activeCalls < 1; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }

      const admBtn = makeFakeEl("button");
      admBtn.setAttribute("data-admission", "auto");
      h.dispatchDocClick(admBtn);
      await Promise.resolve();
      await Promise.resolve();
      expect(h.api.getState().isBusy).toBe(true);

      const timeoutEntries = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 8000);
      expect(timeoutEntries.length).toBe(1);
      const [tid, timeoutEntry] = timeoutEntries[0]!;
      h.timeoutCallbacks.delete(tid);
      timeoutEntry.fn();

      for (let i = 0; i < 30 && h.api.getState().isBusy; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }

      expect(h.api.getState().isBusy).toBe(false);
      expect(h.api.getState().activeShare?.admissionMode).toBe("manual");
      expect(h.api.getState().selectedOptions.admissionMode).toBe("manual");
      expect(h.getEl("status-banner").classList.contains("hidden")).toBe(false);
      expect(h.getEl("status-banner").classList.contains("info")).toBe(false);

      await h.api.stopShare();
      expect(stopCalls).toBe(1);
      expect(h.api.getState().activeShare).toBeNull();
    }

    // Case 3: Stalled TTL POST without AbortController where server applied updated expiresAt
    {
      let activeCalls = 0;
      let serverExpiresAt = Date.now() + 14_400_000;
      const updatedExpiresAt = Date.now() + 3_600_000;

      const h = createPickerHarness({
        html,
        hash: "#bootstrap=boot_stall_3",
        useFakeTimeouts: true,
        disableAbortController: true,
        fetchImpl: async (url) => {
          if (url === "/api/launcher/bootstrap") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ sessionBearer: "bearer_stall_3", expiresAt: Date.now() + 600_000 }),
            };
          }
          if (url === "/api/launcher/sessions") {
            return { ok: true, status: 200, json: async () => ({ sessions: [], ambiguous: false }) };
          }
          if (url === "/api/launcher/consents") {
            return { ok: true, status: 200, json: async () => ({ consents: [] }) };
          }
          if (url === "/api/launcher/active") {
            activeCalls += 1;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                active: true,
                share: {
                  shareId: "shr_stall_3",
                  title: "Synthetic Session 3",
                  agent: "claude",
                  disclosureLevel: "activity_plus_chat",
                  admissionMode: "manual",
                  expiresAt: serverExpiresAt,
                  pendingKnocks: [],
                },
                pendingKnocks: [],
              }),
            };
          }
          if (url === "/api/host/shares/shr_stall_3/ttl") {
            serverExpiresAt = updatedExpiresAt;
            return await new Promise<never>(() => {});
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      for (let i = 0; i < 20 && activeCalls < 1; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }

      const ttlBtn = makeFakeEl("button");
      ttlBtn.setAttribute("data-ttl", "1h");
      h.dispatchDocClick(ttlBtn);
      await Promise.resolve();
      await Promise.resolve();
      expect(h.api.getState().isBusy).toBe(true);

      const timeoutEntries = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 8000);
      expect(timeoutEntries.length).toBe(1);
      const [tid, timeoutEntry] = timeoutEntries[0]!;
      h.timeoutCallbacks.delete(tid);
      timeoutEntry.fn();

      for (let i = 0; i < 30 && h.api.getState().isBusy; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }

      expect(h.api.getState().isBusy).toBe(false);
      expect(h.api.getState().activeShare?.expiresAt).toBe(updatedExpiresAt);
      expect(h.api.getState().selectedOptions.ttl).toBe("1h");
      expect(h.getEl("status-banner").classList.contains("info")).toBe(true);
    }

    // Case 4: 4h share -> request 1h POST times out before reaching server while concurrent host extends expiry beyond 4h (to 5h).
    // Must NOT falsely confirm 1h or report success; displays authoritative 5h expiry and clears stale preset selection.
    {
      let activeCalls = 0;
      let stopCalls = 0;
      const initialExpiresAt = Date.now() + 4 * 60 * 60 * 1000;
      const extendedExpiresAt = initialExpiresAt + 60 * 60 * 1000; // concurrent host extends +1h -> 5h total
      let serverExpiresAt = initialExpiresAt;

      const h = createPickerHarness({
        html,
        hash: "#bootstrap=boot_stall_4",
        useFakeTimeouts: true,
        trackTtlButtons: true,
        fetchImpl: async (url) => {
          if (url === "/api/launcher/bootstrap") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ sessionBearer: "bearer_stall_4", expiresAt: Date.now() + 600_000 }),
            };
          }
          if (url === "/api/launcher/sessions") {
            return { ok: true, status: 200, json: async () => ({ sessions: [], ambiguous: false }) };
          }
          if (url === "/api/launcher/consents") {
            return { ok: true, status: 200, json: async () => ({ consents: [] }) };
          }
          if (url === "/api/launcher/active") {
            activeCalls += 1;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                active: true,
                share: {
                  shareId: "shr_stall_4",
                  title: "Synthetic Session 4",
                  agent: "claude",
                  disclosureLevel: "activity_plus_chat",
                  admissionMode: "manual",
                  expiresAt: serverExpiresAt,
                  pendingKnocks: [],
                },
                pendingKnocks: [],
              }),
            };
          }
          if (url === "/api/host/shares/shr_stall_4/ttl") {
            // POST never reaches server / times out; meanwhile another host control extends share beyond 4h
            serverExpiresAt = extendedExpiresAt;
            return await new Promise<never>(() => {});
          }
          if (url === "/api/host/shares/shr_stall_4/stop") {
            stopCalls += 1;
            return { ok: true, status: 200, json: async () => ({ ok: true }) };
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      for (let i = 0; i < 20 && activeCalls < 1; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(h.api.getState().activeShare?.expiresAt).toBe(initialExpiresAt);
      expect(h.ttlButtons.find((b) => b.getAttribute("data-ttl") === "4h")?.classList.contains("active")).toBe(true);

      const ttlBtn = makeFakeEl("button");
      ttlBtn.setAttribute("data-ttl", "1h");
      h.dispatchDocClick(ttlBtn);
      await Promise.resolve();
      await Promise.resolve();
      expect(h.api.getState().isBusy).toBe(true);

      const timeoutEntries = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 8000);
      expect(timeoutEntries.length).toBe(1);
      const [tid, timeoutEntry] = timeoutEntries[0]!;
      h.timeoutCallbacks.delete(tid);
      timeoutEntry.fn();

      for (let i = 0; i < 30 && h.api.getState().isBusy; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }

      expect(h.api.getState().isBusy).toBe(false);
      // Authoritative 5h expiry is loaded and displayed
      expect(h.api.getState().activeShare?.expiresAt).toBe(extendedExpiresAt);
      expect(h.getEl("active-remaining").textContent).toContain("5時間");
      // Must NOT falsely confirm 1h or keep stale 4h selection
      expect(h.api.getState().selectedOptions.ttl).toBe("");
      for (const preset of ["4h", "1h", "30m"] as const) {
        const btn = h.ttlButtons.find((b) => b.getAttribute("data-ttl") === preset)!;
        expect(btn.classList.contains("active"), preset).toBe(false);
        expect(btn.getAttribute("aria-pressed"), preset).toBe("false");
      }
      // Banner reports timeout error (NOT info / success confirmation)
      expect(h.getEl("status-banner").classList.contains("hidden")).toBe(false);
      expect(h.getEl("status-banner").classList.contains("info")).toBe(false);
      expect(h.getEl("status-banner-text").textContent).toContain("タイムアウト");
      expect(h.getEl("status-banner-text").textContent).not.toContain("反映されていました");

      // Stopping the share restores default pre-start TTL ("4h") cleanly
      await h.api.stopShare();
      expect(stopCalls).toBe(1);
      expect(h.api.getState().activeShare).toBeNull();
      expect(h.api.getState().selectedOptions.ttl).toBe("4h");
    }

    // Case 5: 4h share -> request 1h POST times out while concurrent host sets TTL to 30m.
    // Must NOT confirm 1h as applied; reflects authoritative 30m expiry and reports timeout error.
    {
      let activeCalls = 0;
      const initialExpiresAt = Date.now() + 4 * 60 * 60 * 1000;
      let serverExpiresAt = initialExpiresAt;
      let thirtyMinExpiresAt = 0;

      const h = createPickerHarness({
        html,
        hash: "#bootstrap=boot_stall_5",
        useFakeTimeouts: true,
        trackTtlButtons: true,
        fetchImpl: async (url) => {
          if (url === "/api/launcher/bootstrap") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ sessionBearer: "bearer_stall_5", expiresAt: Date.now() + 600_000 }),
            };
          }
          if (url === "/api/launcher/sessions") {
            return { ok: true, status: 200, json: async () => ({ sessions: [], ambiguous: false }) };
          }
          if (url === "/api/launcher/consents") {
            return { ok: true, status: 200, json: async () => ({ consents: [] }) };
          }
          if (url === "/api/launcher/active") {
            activeCalls += 1;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                active: true,
                share: {
                  shareId: "shr_stall_5",
                  title: "Synthetic Session 5",
                  agent: "claude",
                  disclosureLevel: "activity_plus_chat",
                  admissionMode: "manual",
                  expiresAt: serverExpiresAt,
                  pendingKnocks: [],
                },
                pendingKnocks: [],
              }),
            };
          }
          if (url === "/api/host/shares/shr_stall_5/ttl") {
            thirtyMinExpiresAt = Date.now() + 30 * 60 * 1000;
            serverExpiresAt = thirtyMinExpiresAt;
            return await new Promise<never>(() => {});
          }
          return { ok: false, status: 404, json: async () => ({}) };
        },
      });

      for (let i = 0; i < 20 && activeCalls < 1; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }

      const ttlBtn = makeFakeEl("button");
      ttlBtn.setAttribute("data-ttl", "1h");
      h.dispatchDocClick(ttlBtn);
      await Promise.resolve();
      await Promise.resolve();

      const timeoutEntries = Array.from(h.timeoutCallbacks.entries()).filter(([, t]) => t.ms === 8000);
      expect(timeoutEntries.length).toBe(1);
      const [tid, timeoutEntry] = timeoutEntries[0]!;
      h.timeoutCallbacks.delete(tid);
      timeoutEntry.fn();

      for (let i = 0; i < 30 && h.api.getState().isBusy; i += 1) {
        await new Promise((r) => setTimeout(r, 5));
      }

      expect(h.api.getState().isBusy).toBe(false);
      expect(h.api.getState().activeShare?.expiresAt).toBe(thirtyMinExpiresAt);
      expect(h.api.getState().selectedOptions.ttl).toBe("30m");
      expect(h.ttlButtons.find((b) => b.getAttribute("data-ttl") === "1h")?.classList.contains("active")).toBe(false);
      expect(h.ttlButtons.find((b) => b.getAttribute("data-ttl") === "4h")?.classList.contains("active")).toBe(false);
      expect(h.ttlButtons.find((b) => b.getAttribute("data-ttl") === "30m")?.classList.contains("active")).toBe(true);
      expect(h.getEl("status-banner").classList.contains("hidden")).toBe(false);
      expect(h.getEl("status-banner").classList.contains("info")).toBe(false);
    }
  });

  test("Astra PR19-2: canceled navigation (beforeunload without pagehide) keeps pending approval poll AND approved live guest stream/timers alive", async () => {
    // Case 1: In-flight approval poll survives canceled navigation (beforeunload without pagehide) and succeeds on host approval
    {
      let statusCalls = 0;
      let hostApproved = false;
      let firstPollSignal: AbortSignal | undefined;
      let resolveFirstPoll!: (res: { ok: boolean; status: number; json: () => Promise<unknown> }) => void;

      const h = createGuestHarness({
        fetchImpl: async (url, init) => {
          if (url === "/api/knock") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ guestId: "g_stay1", guestToken: "t_stay1", state: "pending" }),
            };
          }
          if (url === "/api/knock/g_stay1/status") {
            statusCalls += 1;
            if (statusCalls === 1) {
              firstPollSignal = init?.signal ?? undefined;
              return await new Promise((resolve) => {
                resolveFirstPoll = resolve;
              });
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: hostApproved ? "approved" : "pending",
                streamState: "active",
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({ state: "active", events: [], nextCursor: 0 }) };
        },
      });

      const entered = await h.api.sendKnock("GuestStayInFlight");
      expect(entered).toBe(false);
      expect(statusCalls).toBe(1);
      expect(firstPollSignal?.aborted).toBe(false);

      // User starts navigating away, then cancels ("Stay on page"): beforeunload fires without pagehide/pageshow
      h.dispatchWinEvent("beforeunload");
      await Promise.resolve();
      await Promise.resolve();

      // In-flight poll MUST NOT be aborted
      expect(firstPollSignal?.aborted).toBe(false);
      expect(h.api.getState().liveStarted).toBe(false);

      // First poll returns pending and schedules next 1000ms poll
      resolveFirstPoll({
        ok: true,
        status: 200,
        json: async () => ({ state: "pending", streamState: "active" }),
      });
      await new Promise((r) => setTimeout(r, 15));

      const retryTimer = h.scheduledTimeouts.find((t) => !t.cleared && t.ms === 1000);
      expect(retryTimer).toBeDefined();

      // Host approves -> scheduled poll fires and transitions guest into live view
      hostApproved = true;
      retryTimer!.fn();
      await new Promise((r) => setTimeout(r, 20));

      expect(statusCalls).toBe(2);
      expect(h.api.getState().liveStarted).toBe(true);
      expect(h.getEl("knock-view").classList.contains("hidden")).toBe(true);
      expect(h.getEl("live-view").classList.contains("hidden")).toBe(false);
    }

    // Case 2: Scheduled retry-timer approval poll survives canceled navigation (beforeunload without pagehide) and succeeds on host approval
    {
      let statusCalls = 0;
      let hostApproved = false;

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/knock") {
            return {
              ok: true,
              status: 200,
              json: async () => ({ guestId: "g_stay2", guestToken: "t_stay2", state: "pending" }),
            };
          }
          if (url === "/api/knock/g_stay2/status") {
            statusCalls += 1;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: hostApproved ? "approved" : "pending",
                streamState: "active",
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({ state: "active", events: [], nextCursor: 0 }) };
        },
      });

      await h.api.sendKnock("GuestStayTimer");
      await new Promise((r) => setTimeout(r, 15));
      expect(statusCalls).toBe(1);

      const activeRetryBefore = h.scheduledTimeouts.filter((t) => !t.cleared && t.ms === 1000);
      expect(activeRetryBefore).toHaveLength(1);

      // Canceled navigation: beforeunload fires without pagehide/pageshow
      h.dispatchWinEvent("beforeunload");
      await Promise.resolve();
      await Promise.resolve();

      // Retry timer MUST still be armed (not cleared by beforeunload)
      expect(activeRetryBefore[0]!.cleared).toBe(false);

      // Host approves -> timer fires -> guest enters live!
      hostApproved = true;
      activeRetryBefore[0]!.fn();
      await new Promise((r) => setTimeout(r, 20));

      expect(statusCalls).toBe(2);
      expect(h.api.getState().liveStarted).toBe(true);
      expect(h.getEl("knock-view").classList.contains("hidden")).toBe(true);
      expect(h.getEl("live-view").classList.contains("hidden")).toBe(false);
    }

    // Case 3: Already-approved LIVE guest survives canceled navigation (beforeunload without pagehide/pageshow)
    // and continues receiving SSE events, disclosure updates, and TTL/fallback timers, while actual pagehide/pageshow still tears down & restores.
    {
      let currentLevel: "activity_plus_chat" | "activity_only" = "activity_plus_chat";
      let currentRev = 1;
      let resyncEventsCalls = 0;

      const initialAct = {
        id: "ev_live_1",
        seq: 1,
        kind: "activity",
        ts: 1001,
        disclosureRevision: 1,
        payload: { toolName: "bash", summary: "Initial step", suppressedFields: [] },
        redactions: { count: 0, categories: [] },
      };
      const postCancelChat = {
        id: "ev_live_2",
        seq: 2,
        kind: "chat",
        ts: 1002,
        disclosureRevision: 1,
        payload: {
          role: "assistant",
          speaker: { name: "Assistant", kind: "agent" },
          text: "Post-cancel live chat message",
        },
        redactions: { count: 0, categories: [] },
      };
      const postDisclosureGoal = {
        id: "ev_live_3",
        seq: 3,
        kind: "goal_update",
        ts: 1003,
        disclosureRevision: 2,
        payload: { goal: "Post-disclosure narrowed goal" },
        redactions: { count: 0, categories: [] },
      };

      const h = createGuestHarness({
        fetchImpl: async (url) => {
          if (url === "/api/stream/status") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                state: "active",
                remainingMs: 3_600_000,
                disclosure: { level: currentLevel, includeRawStdout: false },
                disclosureRevision: currentRev,
                allowedGuestViews: currentLevel === "activity_only" ? ["activity_only"] : ["all", "chat_only", "activity_only"],
                activeFiles: [],
              }),
            };
          }
          if (url.startsWith("/api/stream/events")) {
            resyncEventsCalls += 1;
            const afterMatch = /afterSeq=(\d+)/.exec(url);
            const afterSeq = afterMatch ? Number(afterMatch[1]) : 0;
            const allEvents =
              currentRev >= 2
                ? [
                    { ...initialAct, disclosureRevision: 2 },
                    postDisclosureGoal,
                  ]
                : [initialAct];
            const events = allEvents.filter((e) => e.seq > afterSeq);
            const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events,
                nextCursor,
                disclosureLevel: currentLevel,
                disclosure: { level: currentLevel, includeRawStdout: false },
                disclosureRevision: currentRev,
                allowedGuestViews: currentLevel === "activity_only" ? ["activity_only"] : ["all", "chat_only", "activity_only"],
              }),
            };
          }
          return { ok: true, status: 200, json: async () => ({ state: "active" }) };
        },
      });

      h.api.setGuestAuth("g_live_stay", "tok_live_stay");
      h.api.enterLive();
      await new Promise((r) => setTimeout(r, 25));

      expect(h.api.getState().liveStarted).toBe(true);
      expect(h.getEl("g-status-text").textContent).toBe("LIVE");
      expect(h.createdEventSources.length).toBe(1);
      const liveEs = h.createdEventSources[0]!;
      expect(liveEs.closed).toBe(false);

      const emitSse = (es: typeof liveEs, type: string, data: unknown) => {
        const list = es.listeners.get(type) ?? [];
        for (const fn of list) fn({ data: JSON.stringify(data) });
      };

      // Confirm initial SSE disclosure revision 1 (matching real server replaySseBacklog)
      emitSse(liveEs, "disclosure", {
        level: "activity_plus_chat",
        disclosureRevision: 1,
        allowedGuestViews: ["all", "chat_only", "activity_only"],
      });
      await new Promise((r) => setTimeout(r, 15));

      const activeIntervalsBefore = h.scheduledIntervals.filter((iv) => !iv.cleared);
      expect(activeIntervalsBefore.some((iv) => iv.ms === 1000)).toBe(true); // fallback poll & TTL timers active

      // Canceled navigation: beforeunload fires with NO subsequent pagehide or pageshow
      h.dispatchWinEvent("beforeunload");
      await Promise.resolve();
      await Promise.resolve();

      // Live EventSource and timers MUST remain alive (not frozen!)
      expect(liveEs.closed).toBe(false);
      expect(h.api.getState().fallbackPollTimer).not.toBeNull();
      expect(activeIntervalsBefore.every((iv) => !iv.cleared)).toBe(true);

      // Next live event arrives over the still-open EventSource
      emitSse(liveEs, "stream_event", postCancelChat);
      await Promise.resolve();
      expect(h.api.getState().received.some((e) => e.id === "ev_live_2")).toBe(true);
      expect(h.getEl("g-feed").innerHTML).toContain("Post-cancel live chat message");

      // Subsequent disclosure update arrives over the still-open EventSource and triggers resync
      const resyncCallsBefore = resyncEventsCalls;
      currentLevel = "activity_only";
      currentRev = 2;
      emitSse(liveEs, "disclosure", {
        level: "activity_only",
        disclosureRevision: 2,
        allowedGuestViews: ["activity_only"],
      });
      for (let i = 0; i < 30 && h.api.getState().disclosureResyncPending; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }
      await new Promise((r) => setTimeout(r, 15));

      expect(resyncEventsCalls).toBeGreaterThan(resyncCallsBefore);
      expect(h.api.getState().disclosureLevel).toBe("activity_only");
      expect(h.api.getState().received.some((e) => e.id === "ev_live_2")).toBe(false);
      expect(h.getEl("g-feed").innerHTML).not.toContain("Post-cancel live chat message");
      expect(h.api.getState().received.some((e) => e.id === "ev_live_3")).toBe(true);
      expect(h.getEl("g-goal").innerHTML).toContain("Post-disclosure narrowed goal");

      // Actual bfcache pagehide ({ persisted: true }) DOES tear down EventSource & timers,
      // and pageshow ({ persisted: true }) reconnects SSE and resyncs cleanly.
      h.dispatchWinEvent("pagehide", { persisted: true });
      await Promise.resolve();
      expect(liveEs.closed).toBe(true);
      expect(h.api.getState().fallbackPollTimer).toBeNull();

      h.dispatchWinEvent("pageshow", { persisted: true });
      await new Promise((r) => setTimeout(r, 25));
      expect(h.createdEventSources.length).toBe(2);
      expect(h.createdEventSources[1]!.closed).toBe(false);
      expect(h.api.getState().fallbackPollTimer).not.toBeNull();
    }
  });
});
