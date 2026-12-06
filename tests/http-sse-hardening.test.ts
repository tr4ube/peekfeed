import { expect, spyOn, test } from "bun:test";
import { EventEmitter } from "node:events";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createConnection } from "node:net";
import { SharedStreamSession } from "../src/core/stream.ts";
import { handleHostControlRoute, PeekfeedSidecarServer } from "../src/server/http.ts";
import { renderGuestUiHtml } from "../src/web/ui.ts";

const hostToken = "synthetic-host-token";
const queueCap = 256 * 1024;

function makeSidecar() {
  let now = 1_700_000_000_000;
  const session = new SharedStreamSession({
    publisher: { kind: "codex", sessionId: "synthetic-session" },
    scope: { kind: "session", cutoff: { mode: "from_now", sinceTs: now } },
    admissionMode: "auto",
    ttlMs: 30_000,
    clock: () => now,
  });
  return {
    sidecar: new PeekfeedSidecarServer({ session, hostToken }),
    session,
    advance: (ms: number) => { now += ms; },
  };
}

function rawGet(port: number, target: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = createConnection({ host: "127.0.0.1", port }, () => {
      socket.write(`GET ${target} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`);
    });
    let response = "";
    socket.setEncoding("utf8");
    socket.setTimeout(2000, () => socket.destroy(new Error("No HTTP response")));
    socket.on("data", (chunk) => { response += chunk; });
    socket.once("error", reject);
    socket.once("end", () => resolve(response));
  });
}

test("a malformed request target returns JSON and the sidecar still serves requests", async () => {
  const { sidecar } = makeSidecar();
  const { port, localUrl } = await sidecar.start();
  try {
    const response = await rawGet(port, "//[");
    expect(response).toContain("HTTP/1.1 400");
    expect(response).toContain('{"error":"Invalid request target"}');
    expect((await fetch(localUrl + "/api/info")).status).toBe(200);
  } finally {
    await sidecar.close();
  }
});

test("the share-scoped host handler consumes malformed targets without CORS", async () => {
  const server = createServer(async (req, res) => {
    if (!await handleHostControlRoute(req, res, { activeShareId: undefined })) {
      res.writeHead(404).end();
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("Missing TCP address");
    const response = await rawGet(address.port, "//[");
    expect(response).toContain("HTTP/1.1 400");
    expect(response).toContain('{"error":"Invalid request target"}');
    expect(response.toLowerCase()).not.toContain("access-control-allow-origin");
    expect(await rawGet(address.port, "/unrelated")).toContain("HTTP/1.1 404");
  } finally {
    await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});

class SyntheticSseResponse extends EventEmitter {
  writableEnded = false;
  destroyed = false;
  writableLength = 0;
  blocked = false;
  frames: string[] = [];

  writeHead() {}
  flushHeaders() {}
  write(frame: string) {
    this.frames.push(frame);
    if (!this.blocked) return true;
    this.writableLength += Buffer.byteLength(frame);
    return false;
  }
  destroy() {
    this.destroyed = true;
    this.emit("close");
  }
  end() {
    this.writableEnded = true;
    this.emit("close");
  }
}

async function withSseFixture(run: (fixture: Awaited<ReturnType<typeof openTestSse>>) => Promise<void> | void, backlog = false) {
  const setup = makeSidecar();
  const { sidecar, session } = setup;
  try {
    await sidecar.start();
    if (backlog) {
      session.ingest({ id: "backlog-1", kind: "goal_update", ts: session.getStream().createdAt, goal: "Synthetic snapshot" });
      session.ingest({ id: "backlog-2", kind: "goal_update", ts: session.getStream().createdAt, goal: "Synthetic follow-up" });
    }
    await run(await openTestSse(setup, backlog));
  } finally {
    await sidecar.close();
  }
}

async function openTestSse(setup: ReturnType<typeof makeSidecar>, blocked: boolean) {
  const { sidecar, session } = setup;
  const knock = await fetch(sidecar.localUrl + "/api/knock", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ guestName: "Synthetic viewer" }),
  });
  expect(knock.status).toBe(201);
  const { guestToken } = await knock.json();
  const internals = sidecar as unknown as {
    handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void>;
    sseClients: Set<unknown>;
  };
  const response = new SyntheticSseResponse();
  response.blocked = blocked;
  // Simulate a tight buffer from earlier writes so the backlog reaches the cap.
  if (blocked) response.writableLength = queueCap - 450;
  const req = { method: "GET", headers: {}, url: "/api/stream/sse?token=" + encodeURIComponent(guestToken) };
  const heartbeatHandle = { unref() {} } as unknown as ReturnType<typeof setInterval>;
  let heartbeat: (() => void) | undefined;
  let heartbeatCleared = false;
  let unsubscribeCalls = 0;
  const subscribeGuest = session.subscribeGuest.bind(session);
  const subscriptionSpy = spyOn(session, "subscribeGuest").mockImplementation((id, listener) => {
    const unsubscribe = subscribeGuest(id, listener);
    return () => {
      unsubscribeCalls++;
      unsubscribe();
    };
  });
  const originalClear = globalThis.clearInterval;
  const timerSpy = spyOn(globalThis, "setInterval").mockImplementation((fn, delay) => {
    expect(delay).toBe(15_000);
    heartbeat = fn as () => void;
    return heartbeatHandle;
  });
  const clearSpy = spyOn(globalThis, "clearInterval").mockImplementation((handle) => {
    if (handle === heartbeatHandle) heartbeatCleared = true;
    else originalClear(handle);
  });
  let request: Promise<void>;
  try {
    request = internals.handleRequest(req as IncomingMessage, response as unknown as ServerResponse);
  } finally {
    timerSpy.mockRestore();
    subscriptionSpy.mockRestore();
    clearSpy.mockRestore();
  }
  await request;
  expect(heartbeat).toBeDefined();

  function runWithTimerTracking(fn: () => void) {
    const cleanupSpy = spyOn(globalThis, "clearInterval").mockImplementation((handle) => {
      if (handle === heartbeatHandle) heartbeatCleared = true;
      else originalClear(handle);
    });
    try { fn(); } finally { cleanupSpy.mockRestore(); }
  }

  return {
    ...setup, response, runWithTimerTracking,
    heartbeat: heartbeat!,
    cleanup: () => ({ heartbeatCleared, unsubscribeCalls, clients: internals.sseClients.size }),
    ingest: (id: string) => session.ingest({ id, kind: "goal_update", goal: "Synthetic live update", ts: session.getStream().createdAt }),
  };
}

test("SSE backlog stops writing at the cap and cleans up immediately", async () => {
  await withSseFixture(({ response, cleanup, ingest }) => {
    expect(response.destroyed).toBe(true);
    expect(response.writableLength).toBeLessThanOrEqual(queueCap);
    expect(response.frames.join("")).toContain("backlog-1");
    expect(response.frames.join("")).not.toContain("backlog-2");
    expect(cleanup()).toEqual({ heartbeatCleared: true, unsubscribeCalls: 1, clients: 0 });
    const frameCount = response.frames.length;
    ingest("after-close");
    expect(response.frames).toHaveLength(frameCount);
  }, true);
});

test("SSE tolerates a drained write and evicts a stalled client during a disclosure update", async () => {
  await withSseFixture(({ response, cleanup, ingest, session, runWithTimerTracking }) => {
    response.blocked = true;
    ingest("transient-backpressure");
    expect(response.destroyed).toBe(false);
    expect(response.frames.at(-1)).toContain("transient-backpressure");
    response.writableLength = 0;
    response.emit("drain");
    response.blocked = false;
    ingest("after-drain");
    expect(response.frames.at(-1)).toContain("after-drain");

    response.writableLength = queueCap;
    response.blocked = true;
    const frameCount = response.frames.length;
    runWithTimerTracking(() => session.setDisclosure({ level: "chat_only" }));
    expect(response.destroyed).toBe(true);
    expect(response.frames).toHaveLength(frameCount);
    expect(cleanup()).toEqual({ heartbeatCleared: true, unsubscribeCalls: 1, clients: 0 });
    expect(response.listenerCount("drain")).toBe(0);
  });
});

test("persistent SSE backpressure is evicted even below the byte cap", async () => {
  await withSseFixture(({ response, cleanup, ingest, heartbeat, runWithTimerTracking }) => {
    let now = Date.now();
    const clock = spyOn(Date, "now").mockImplementation(() => now);
    try {
      response.blocked = true;
      ingest("stalled-live-event");
      expect(response.writableLength).toBeLessThan(queueCap);
      expect(response.destroyed).toBe(false);
      now += 15_000;
      runWithTimerTracking(heartbeat);
      expect(response.destroyed).toBe(true);
      expect(cleanup()).toEqual({ heartbeatCleared: true, unsubscribeCalls: 1, clients: 0 });
    } finally {
      clock.mockRestore();
    }
  });
});

test("idle SSE pings report the extended deadline and end after authoritative expiry", async () => {
  await withSseFixture(async ({ sidecar, session, response, heartbeat, advance, cleanup, runWithTimerTracking }) => {
    function readPing() {
      heartbeat();
      const frame = response.frames.at(-1) ?? "";
      expect(frame).toStartWith("event: ping\ndata: ");
      return JSON.parse(frame.split("\n")[1]!.slice("data: ".length));
    }
    const oldExpiry = session.getStream().expiresAt;
    expect(readPing()).toEqual({ expiresAt: oldExpiry, remainingMs: 30_000, state: "active" });

    const extend = await fetch(sidecar.localUrl + "/api/host/extend", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Peekfeed-Host-Token": hostToken },
      body: JSON.stringify({ minutes: 1 }),
    });
    expect(extend.status).toBe(200);
    const { expiresAt } = await extend.json();
    expect(expiresAt).toBe(oldExpiry + 60_000);

    advance(31_000);
    expect(readPing()).toEqual({ expiresAt, remainingMs: 59_000, state: "active" });
    expect(response.writableEnded).toBe(false);
    advance(59_000);
    runWithTimerTracking(() => {
      expect(readPing()).toEqual({ expiresAt, remainingMs: 0, state: "expired" });
    });
    expect(response.writableEnded).toBe(true);
    expect(cleanup()).toEqual({ heartbeatCleared: true, unsubscribeCalls: 1, clients: 0 });
  });
});

test("guest countdown follows pings and checks server status before closing an idle stream", async () => {
  const shareUrl = "https://viewer.example.test";
  const html = renderGuestUiHtml({ shareUrl });
  const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
  if (!script) throw new Error("Missing guest script");

  const makeElement = () => ({
    textContent: "",
    classList: { add() {}, remove() {}, toggle() {} },
    addEventListener() {},
    querySelectorAll: () => [],
    setAttribute() {},
  });
  const elements = new Map<string, ReturnType<typeof makeElement>>();
  const getElement = (id: string) => {
    if (!elements.has(id)) elements.set(id, makeElement());
    return elements.get(id)!;
  };
  const intervals = new Map<number, () => void>();
  const pingListeners = new Map<string, (msg: { data: string }) => void>();
  let closed = false;
  class ViewerEventSource {
    addEventListener(type: string, fn: (msg: { data: string }) => void) {
      pingListeners.set(type, fn);
    }
    close() { closed = true; }
  }
  const initialNow = 1_700_000_000_000;
  let now = initialNow;
  let deadline = now + 10_000;
  const Clock = class extends Date {
    static override now() { return now; }
  };
  let statusRequests = 0;
  let respondToStatus: (() => Promise<Response>) | undefined;
  const status = () => Response.json({
    state: "active",
    expiresAt: deadline,
    remainingMs: deadline - now,
    disclosure: { level: "activity_plus_chat" },
  });
  const fakeFetch = async (url: string, opts?: RequestInit) => {
    if (url === "/api/info") {
      return Response.json({ state: "active", admissionMode: "auto", remainingMs: 10_000 });
    }
    if (url === "/api/knock") {
      return Response.json({ guestId: "viewer", guestToken: "synthetic-guest-token", state: "approved" });
    }
    if (url.startsWith("/api/stream/events?")) {
      return Response.json({ events: [], nextCursor: 0 });
    }
    if (url === "/api/stream/status") {
      expect(new Headers(opts?.headers).get("authorization")).toBe("Bearer synthetic-guest-token");
      statusRequests++;
      return respondToStatus ? respondToStatus() : status();
    }
    throw new Error("Unexpected request " + url);
  };

  new Function(
    "window", "document", "location", "EventSource", "fetch", "Date",
    "setInterval", "clearInterval", "setTimeout",
    script,
  )(
    { addEventListener() {} },
    {
      body: { dataset: { shareUrl } },
      addEventListener() {},
      querySelectorAll: () => [],
      getElementById: getElement,
    },
    { origin: shareUrl },
    ViewerEventSource,
    fakeFetch,
    Clock,
    (fn: () => void, ms: number) => { intervals.set(ms, fn); return ms; },
    (id: number) => intervals.delete(id),
    () => 1,
  );
  // Let the initial status and backlog responses finish applying.
  const flush = () => new Promise<void>((resolve) => setTimeout(resolve, 0));
  await flush();
  expect(statusRequests).toBe(1);
  expect(getElement("g-ttl-eyebrow").textContent).toBe("残り 10s");
  const tick = intervals.get(15_000)!;

  deadline = initialNow + 35_000;
  pingListeners.get("ping")!({ data: JSON.stringify({ state: "active", expiresAt: deadline, remainingMs: 35_000 }) });
  expect(getElement("g-ttl-eyebrow").textContent).toBe("残り 35s");
  now = initialNow + 15_000;
  tick();
  expect(statusRequests).toBe(1);
  expect(closed).toBe(false);

  // The host extended again but the new heartbeat has not arrived yet.
  now = initialNow + 35_000;
  deadline = initialNow + 80_000;
  respondToStatus = async () => new Response(null, { status: 503 });
  tick();
  await flush();
  expect(statusRequests).toBe(2);
  expect(closed).toBe(false);
  expect(getElement("g-status-text").textContent).toBe("LIVE");
  expect(getElement("g-ttl-eyebrow").textContent).toBe("残り 0s");

  const pending = Promise.withResolvers<Response>();
  respondToStatus = () => pending.promise;
  tick();
  expect(statusRequests).toBe(3);
  expect(closed).toBe(false);
  pending.resolve(status());
  await flush();
  expect(getElement("g-ttl-eyebrow").textContent).toBe("残り 45s");
  expect(closed).toBe(false);

  now = deadline;
  respondToStatus = async () => Response.json({ code: "STREAM_EXPIRED" }, { status: 403 });
  tick();
  expect(closed).toBe(false);
  await flush();
  expect(statusRequests).toBe(4);
  expect(closed).toBe(true);
  expect(getElement("g-status-text").textContent).toBe("EXPIRED");
  expect(intervals.size).toBe(0);
});
