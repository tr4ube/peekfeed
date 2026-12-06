import { describe, expect, spyOn, test } from "bun:test";
import { createServer } from "node:http";
import { createConnection } from "node:net";
import type { ProjectedStreamEvent, RawAttachment } from "../src/core/model.ts";
import {
  sanitizeProjectedEventForDisclosure,
  SharedStreamSession,
} from "../src/core/stream.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";

function makeAttachment(name: string, text: string): RawAttachment {
  return {
    id: `att-${name}`,
    name,
    summary: `Synthetic ${name}`,
    mimeType: "text/plain",
    kind: "file",
    dataBase64: Buffer.from(text, "utf8").toString("base64"),
  };
}

function rawHttpRequest(port: number, rawRequest: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = createConnection({ host: "127.0.0.1", port }, () => {
      socket.end(rawRequest);
    });
    const chunks: Buffer[] = [];
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.once("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    socket.once("error", reject);
  });
}

describe("Bug 1: attachment revocation under auto_share and lifecycle sync", () => {
  test("revoking an auto_share attachment blocks guest access, clears flags, notifies listeners, and survives policy re-application until re-approved", async () => {
    let now = 1_000_000;
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      ttlMs: 60_000,
      clock: () => now,
      disclosure: { attachmentPolicy: "auto_share" },
    });
    const { guestId } = session.knock({ guestName: "Viewer" });
    const notifications: string[] = [];
    session.subscribeDisclosure((level) => notifications.push(level));

    const ingested = session.ingest({
      id: "msg-auto-att",
      ts: now,
      kind: "message",
      role: "user",
      text: "Synthetic auto-shared attachment",
      attachments: [makeAttachment("notes.txt", "synthetic attachment payload")],
    });
    if (ingested.status !== "emitted" || ingested.event.kind !== "chat") {
      throw new Error("Expected emitted chat event");
    }
    const att = ingested.event.payload.attachments![0]!;
    expect(att.shared).toBe(true);
    expect(att.url).toBe(`/api/stream/attachments/${att.id}`);
    expect(session.isAttachmentShared(att.id)).toBe(true);
    expect(session.getAttachmentForGuest(guestId, att.id)?.bytes.toString("utf8")).toBe(
      "synthetic attachment payload",
    );

    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();
    try {
      const knockRes = await fetch(`${localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "HttpViewer" }),
      });
      const { guestToken } = (await knockRes.json()) as { guestToken: string };
      const guestHeaders = { Authorization: `Bearer ${guestToken}` };
      const hostHeaders = {
        Authorization: `Bearer ${sidecar.hostToken}`,
        "Content-Type": "application/json",
      };

      const beforeRevoke = await fetch(`${localUrl}/api/stream/attachments/${att.id}`, {
        headers: guestHeaders,
      });
      expect(beforeRevoke.status).toBe(200);
      expect(await beforeRevoke.text()).toBe("synthetic attachment payload");

      const revokeRes = await fetch(`${localUrl}/api/host/attachments/${att.id}/revoke`, {
        method: "POST",
        headers: hostHeaders,
        body: "{}",
      });
      expect(revokeRes.status).toBe(200);
      expect(await revokeRes.json()).toEqual({ attachmentId: att.id, shared: false });

      expect(notifications.length).toBe(1);
      expect(session.isAttachmentShared(att.id)).toBe(false);
      expect(att.shared).toBe(false);
      expect(att.url).toBeUndefined();
      expect(session.getAttachmentForGuest(guestId, att.id)).toBeUndefined();

      const afterRevoke = await fetch(`${localUrl}/api/stream/attachments/${att.id}`, {
        headers: guestHeaders,
      });
      expect(afterRevoke.status).toBe(403);

      // Re-applying auto_share does not silently undo explicit per-item revocation.
      session.setAttachmentPolicy("auto_share");
      expect(session.isAttachmentShared(att.id)).toBe(false);
      expect(att.shared).toBe(false);
      expect(att.url).toBeUndefined();

      // Re-approving explicitly restores access.
      const approveRes = await fetch(`${localUrl}/api/host/attachments/${att.id}/approve`, {
        method: "POST",
        headers: hostHeaders,
        body: "{}",
      });
      expect(approveRes.status).toBe(200);
      expect(session.isAttachmentShared(att.id)).toBe(true);
      expect(att.shared).toBe(true);
      expect(att.url).toBe(`/api/stream/attachments/${att.id}`);

      const afterReapprove = await fetch(`${localUrl}/api/stream/attachments/${att.id}`, {
        headers: guestHeaders,
      });
      expect(afterReapprove.status).toBe(200);
      expect(await afterReapprove.text()).toBe("synthetic attachment payload");

      // Expiry syncs lifecycle inside isAttachmentShared.
      now += 60_000;
      expect(session.isAttachmentShared(att.id)).toBe(false);
      expect(session.getState()).toBe("expired");
    } finally {
      await sidecar.close();
    }
  });
});

describe("Bug 2: subagent transcript & toolLog sanitization on disclosure toggle and collapse", () => {
  test("disabling includeSubagentLogs strips retained transcript and toolLog from history, search, and SSE backlog", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: true },
    });
    const { guestId } = session.knock({ guestName: "Viewer" });
    const transcriptMarker = "synthetic-subagent-transcript-marker";
    const toolLogMarker = "synthetic-subagent-tool-log-marker";

    session.ingest({
      id: "sub-1",
      ts: Date.now(),
      kind: "subagent_event",
      parentEventId: "root",
      childId: "child-alpha",
      title: "Synthetic Worker",
      status: "done",
      summary: "Completed task",
      rawTranscript: transcriptMarker,
      rawToolLog: toolLogMarker,
    });

    // Initially visible while includeSubagentLogs is true.
    const initial = session.getRecentEventsForGuest(guestId);
    expect(initial).toHaveLength(1);
    if (initial[0]?.kind !== "subagent_summary") throw new Error("Expected subagent_summary");
    expect(initial[0].payload.logsHidden).toBe(false);
    expect(initial[0].payload.transcript).toBe(transcriptMarker);
    expect(initial[0].payload.toolLog).toBe(toolLogMarker);
    expect(session.searchEventsForGuest(guestId, transcriptMarker)).toHaveLength(1);
    expect(session.searchEventsForGuest(guestId, toolLogMarker)).toHaveLength(1);

    // Turning includeSubagentLogs off strips both transcript and toolLog and sets logsHidden: true.
    session.setDisclosure({ includeSubagentLogs: false });
    const hidden = session.getRecentEventsForGuest(guestId);
    expect(hidden).toHaveLength(1);
    if (hidden[0]?.kind !== "subagent_summary") throw new Error("Expected subagent_summary");
    expect(hidden[0].payload.logsHidden).toBe(true);
    expect("transcript" in hidden[0].payload).toBe(false);
    expect("toolLog" in hidden[0].payload).toBe(false);
    expect(session.searchEventsForGuest(guestId, transcriptMarker)).toHaveLength(0);
    expect(session.searchEventsForGuest(guestId, toolLogMarker)).toHaveLength(0);

    // SSE backlog also omits transcript and toolLog.
    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();
    const abort = new AbortController();
    const timeout = setTimeout(() => abort.abort(), 3000);
    try {
      const knock = await fetch(`${localUrl}/api/knock`, { method: "POST" });
      const { guestToken } = (await knock.json()) as { guestToken: string };
      const response = await fetch(`${localUrl}/api/stream/sse`, {
        headers: { Authorization: `Bearer ${guestToken}` },
        signal: abort.signal,
      });
      const reader = response.body!.getReader();
      let frames = "";
      while (!/id: 1\nevent: stream_event\ndata: [^\n]*\n\n/.test(frames)) {
        const { value, done } = await reader.read();
        if (done) throw new Error("SSE backlog ended prematurely");
        frames += new TextDecoder().decode(value);
      }
      expect(frames).not.toContain(transcriptMarker);
      expect(frames).not.toContain(toolLogMarker);
      expect(frames).toContain('"logsHidden":true');
    } finally {
      clearTimeout(timeout);
      abort.abort();
      await sidecar.close();
    }
  });

  test("collapsing an expanded subagent strips retained transcript and toolLog and notifies disclosure listeners", () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
    });
    const { guestId } = session.knock({ guestName: "Viewer" });
    const notifications: string[] = [];
    session.subscribeDisclosure((level) => notifications.push(level));

    session.expandSubagent("child-beta");
    expect(notifications).toHaveLength(1);
    // Re-expanding the same child is a no-op.
    session.expandSubagent("child-beta");
    expect(notifications).toHaveLength(1);

    session.ingest({
      id: "sub-beta",
      ts: Date.now(),
      kind: "subagent_event",
      parentEventId: "root",
      childId: "child-beta",
      title: "Selective Worker",
      status: "done",
      summary: "Summary stays visible",
      rawTranscript: "beta-transcript-secret",
      rawToolLog: "beta-tool-log-secret",
    });

    // While expanded, transcript & toolLog are visible; activity_only still hides transcript only.
    const whileExpanded = session.getRecentEventsForGuest(guestId)[0]!;
    if (whileExpanded.kind !== "subagent_summary") throw new Error("Expected subagent_summary");
    expect(whileExpanded.payload.logsHidden).toBe(false);
    expect(whileExpanded.payload.transcript).toBe("beta-transcript-secret");
    expect(whileExpanded.payload.toolLog).toBe("beta-tool-log-secret");

    session.setDisclosure({ level: "activity_only" });
    const activityOnlyExpanded = session.getRecentEventsForGuest(guestId)[0]!;
    if (activityOnlyExpanded.kind !== "subagent_summary") throw new Error("Expected subagent_summary");
    expect(activityOnlyExpanded.payload.logsHidden).toBe(false);
    expect("transcript" in activityOnlyExpanded.payload).toBe(false);
    expect(activityOnlyExpanded.payload.toolLog).toBe("beta-tool-log-secret");

    session.setDisclosure({ level: "activity_plus_chat" });
    const countBeforeCollapse = notifications.length;
    session.collapseSubagent("child-beta");
    expect(notifications.length).toBe(countBeforeCollapse + 1);
    // Collapsing again when not expanded does not emit spurious notifications.
    session.collapseSubagent("child-beta");
    expect(notifications.length).toBe(countBeforeCollapse + 1);

    const afterCollapse = session.getRecentEventsForGuest(guestId)[0]!;
    if (afterCollapse.kind !== "subagent_summary") throw new Error("Expected subagent_summary");
    expect(afterCollapse.payload.logsHidden).toBe(true);
    expect("transcript" in afterCollapse.payload).toBe(false);
    expect("toolLog" in afterCollapse.payload).toBe(false);
    expect(session.searchEventsForGuest(guestId, "beta-transcript-secret")).toHaveLength(0);
    expect(session.searchEventsForGuest(guestId, "beta-tool-log-secret")).toHaveLength(0);
    expect(session.searchEventsForGuest(guestId, "Summary stays visible")).toHaveLength(1);
  });

  test("sanitizeProjectedEventForDisclosure honors expandedSubagentIds directly", () => {
    const ev: ProjectedStreamEvent = {
      seq: 1,
      id: "sub-direct",
      ts: 1234,
      kind: "subagent_summary",
      payload: {
        parentEventId: "p",
        childId: "child-1",
        title: "Worker",
        status: "done",
        touchedFiles: [],
        logsHidden: false,
        transcript: "t",
        toolLog: "l",
      },
      redactions: { count: 0, categories: [] },
    };
    const closed = sanitizeProjectedEventForDisclosure(ev, {
      level: "activity_plus_chat",
      includeRawStdout: false,
      includeRawFileContent: false,
      includeSubagentLogs: false,
      attachmentPolicy: "summary_only",
      redactPii: true,
    });
    if (closed.kind !== "subagent_summary") throw new Error("Expected subagent_summary");
    expect(closed.payload.logsHidden).toBe(true);
    expect("transcript" in closed.payload).toBe(false);
    expect("toolLog" in closed.payload).toBe(false);

    const expanded = sanitizeProjectedEventForDisclosure(
      ev,
      {
        level: "activity_plus_chat",
        includeRawStdout: false,
        includeRawFileContent: false,
        includeSubagentLogs: false,
        attachmentPolicy: "summary_only",
        redactPii: true,
      },
      new Set(["child-1"]),
    );
    if (expanded.kind !== "subagent_summary") throw new Error("Expected subagent_summary");
    expect(expanded.payload.logsHidden).toBe(false);
    expect(expanded.payload.transcript).toBe("t");
    expect(expanded.payload.toolLog).toBe("l");
  });
});

describe("Bug 3: finite TTL enforcement in SharedStreamSession and HTTP extend/ttl", () => {
  test("constructor, setTtlFromNow, and extendTtl reject NaN, Infinity, non-positive, and overflowing values", () => {
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 0, -1000]) {
      expect(
        () => new SharedStreamSession({ publisher: { kind: "custom" }, ttlMs: bad }),
      ).toThrow();
    }
    expect(
      () =>
        new SharedStreamSession({
          publisher: { kind: "custom" },
          clock: () => 1e308,
          ttlMs: 1e308,
        }),
    ).toThrow();

    let now = 500_000;
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      ttlMs: 10_000,
      clock: () => now,
    });
    const originalExpiry = session.getStream().expiresAt;

    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 0, -500]) {
      expect(() => session.extendTtl(bad)).toThrow();
      expect(() => session.setTtlFromNow(bad)).toThrow();
    }

    // Overflowing expiresAt + additionalMs is rejected.
    const hugeClockSession = new SharedStreamSession({
      publisher: { kind: "custom" },
      clock: () => 1e308,
      ttlMs: 1000,
    });
    expect(() => hugeClockSession.extendTtl(1e308)).toThrow();
    expect(() => hugeClockSession.setTtlFromNow(1e308)).toThrow();

    // Original session expiry stayed intact and still expires normally.
    expect(session.getStream().expiresAt).toBe(originalExpiry);
    now += 10_000;
    expect(session.getState()).toBe("expired");
  });

  test("POST /api/host/extend ignores overflowing JSON minutes instead of producing Infinity", async () => {
    let now = 1_000_000;
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      ttlMs: 60_000,
      clock: () => now,
    });
    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();
    try {
      const res = await fetch(`${localUrl}/api/host/extend`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sidecar.hostToken}`,
          "Content-Type": "application/json",
        },
        body: '{"minutes": 1e308}',
      });
      expect(res.status).toBe(200);
      const data = (await res.json()) as { expiresAt: number };
      expect(Number.isFinite(data.expiresAt)).toBe(true);
      // Falls back to default 60 minutes (3_600_000 ms).
      expect(data.expiresAt).toBe(1_000_000 + 60_000 + 60 * 60 * 1000);
    } finally {
      await sidecar.close();
    }
  });
});

describe("Bug 4: limit=0, negative, NaN, and oversized limits in stream and HTTP", () => {
  test("getHostPreviewEvents handles limit=0 and non-finite limits accurately", () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
    });
    for (let i = 1; i <= 5; i++) {
      const res = session.ingest({ id: `g-${i}`, ts: i * 1000, kind: "goal_update", goal: `Goal ${i}` });
      expect(res.status).toBe("emitted");
    }
    expect(session.getHostPreviewEvents({ limit: 0 })).toEqual([]);
    expect(session.getHostPreviewEvents({ limit: 0, direction: "forward" })).toEqual([]);
    expect(session.getHostPreviewEvents({ limit: 0.9 })).toEqual([]);
    expect(session.getHostPreviewEvents({ limit: 2 }).map((e) => e.id)).toEqual(["g-4", "g-5"]);
    expect(session.getHostPreviewEvents({ limit: Number.NaN })).toHaveLength(5);
    expect(session.getHostPreviewEvents({ limit: Number.POSITIVE_INFINITY })).toHaveLength(5);
  });

  test("GET /api/stream/events clamps limit=0, -1, NaN, and >200 properly", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
    });
    for (let i = 1; i <= 215; i++) {
      const res = session.ingest({ id: `ev-${i}`, ts: i * 1000, kind: "goal_update", goal: `Goal ${i}` });
      expect(res.status).toBe("emitted");
    }
    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();
    try {
      const knock = await fetch(`${localUrl}/api/knock`, { method: "POST" });
      const { guestToken } = (await knock.json()) as { guestToken: string };
      const headers = { Authorization: `Bearer ${guestToken}` };

      const zero = await fetch(`${localUrl}/api/stream/events?limit=0`, { headers });
      expect(zero.status).toBe(200);
      expect(((await zero.json()) as { events: unknown[] }).events).toHaveLength(0);

      const t0 = Date.now();
      const zeroWait = await fetch(`${localUrl}/api/stream/events?limit=0&waitMs=5000`, { headers });
      expect(zeroWait.status).toBe(200);
      expect(((await zeroWait.json()) as { events: unknown[] }).events).toHaveLength(0);
      expect(Date.now() - t0).toBeLessThan(1000);

      const neg = await fetch(`${localUrl}/api/stream/events?limit=-1`, { headers });
      expect(neg.status).toBe(200);
      expect(((await neg.json()) as { events: unknown[] }).events).toHaveLength(0);

      const nan = await fetch(`${localUrl}/api/stream/events?limit=NaN`, { headers });
      expect(nan.status).toBe(200);
      expect(((await nan.json()) as { events: unknown[] }).events).toHaveLength(50);

      const huge = await fetch(`${localUrl}/api/stream/events?limit=999`, { headers });
      expect(huge.status).toBe(200);
      expect(((await huge.json()) as { events: unknown[] }).events).toHaveLength(200);
    } finally {
      await sidecar.close();
    }
  });
});

describe("Bug 5: POST /api/host/ingest-batch requires direct loopback and validates RawAgentEvent items", () => {
  test("rejects proxied requests even when restrictHostAdminToLocal is false and rejects invalid batch payloads", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      scope: { kind: "session", cutoff: { mode: "all" } },
    });
    const sidecar = new PeekfeedSidecarServer({
      session,
      port: 0,
      restrictHostAdminToLocal: false,
    });
    const { localUrl } = await sidecar.start();
    try {
      const hostHeaders = {
        Authorization: `Bearer ${sidecar.hostToken}`,
        "Content-Type": "application/json",
      };

      // Forced requireLocal blocks proxied ingest-batch even with restrictHostAdminToLocal: false.
      const proxied = await fetch(`${localUrl}/api/host/ingest-batch`, {
        method: "POST",
        headers: { ...hostHeaders, "X-Forwarded-For": "203.0.113.10" },
        body: JSON.stringify({
          events: [{ id: "b1", ts: Date.now(), kind: "goal_update", goal: "Blocked" }],
        }),
      });
      expect(proxied.status).toBe(403);

      // Invalid bodies return 400.
      for (const badBody of [
        {},
        { events: "not-an-array" },
        { events: [null] },
        { events: [{ id: "", ts: 1, kind: "goal_update", goal: "empty-id" }] },
        { events: [{ id: "bad-kind", ts: 1, kind: "unknown_kind" }] },
        { events: [{ id: "bad-ts", ts: "123", kind: "goal_update" }] },
      ]) {
        const res = await fetch(`${localUrl}/api/host/ingest-batch`, {
          method: "POST",
          headers: hostHeaders,
          body: JSON.stringify(badBody),
        });
        expect(res.status).toBe(400);
      }

      // Valid batch succeeds and respects scope.
      const valid = await fetch(`${localUrl}/api/host/ingest-batch`, {
        method: "POST",
        headers: hostHeaders,
        body: JSON.stringify({
          events: [
            { id: "b1", ts: 1000, kind: "goal_update", goal: "Valid batch goal" },
            { id: "b2", ts: 2000, kind: "message", role: "assistant", text: "Valid batch msg" },
          ],
        }),
      });
      expect(valid.status).toBe(200);
      const payload = (await valid.json()) as { count: number };
      expect(payload.count).toBe(2);
      expect(session.getHostPreviewEvents().map((e) => e.id)).toEqual(["b1", "b2"]);
    } finally {
      await sidecar.close();
    }
  });
});

describe("Bug 6: PeekfeedSidecarServer.start() error recovery and concurrency safety", () => {
  test("recovers cleanly after a bind error and deduplicates concurrent start() calls", async () => {
    const blocker = createServer((_req, res) => res.end("occupied"));
    const occupiedPort = await new Promise<number>((resolve, reject) => {
      blocker.once("error", reject);
      blocker.listen(0, "127.0.0.1", () => {
        const addr = blocker.address();
        if (!addr || typeof addr !== "object") {
          reject(new Error("Missing blocker address"));
          return;
        }
        resolve(addr.port);
      });
    });

    const session = new SharedStreamSession({ publisher: { kind: "custom" } });
    const sidecar = new PeekfeedSidecarServer({ session, port: occupiedPort });

    try {
      // First start fails with EADDRINUSE; must not poison the instance.
      await expect(sidecar.start()).rejects.toThrow();

      // Release the port and retry on the exact same sidecar instance.
      await new Promise<void>((resolve) => blocker.close(() => resolve()));

      const subscribeSpy = spyOn(session, "subscribeDisclosure");
      try {
        const results = await Promise.all([sidecar.start(), sidecar.start(), sidecar.start()]);
        expect(results[0]).toEqual(results[1]);
        expect(results[1]).toEqual(results[2]);
        expect(results[0]!.port).toBe(occupiedPort);
        expect(subscribeSpy).toHaveBeenCalledTimes(1);

        const info = await fetch(`${results[0]!.localUrl}/api/info`);
        expect(info.status).toBe(200);
      } finally {
        subscribeSpy.mockRestore();
      }
    } finally {
      await new Promise<void>((resolve) => blocker.close(() => resolve()));
      await sidecar.close();
    }
  });
});

describe("Bug 7: proxy header / Host enforcement and combined-mode /api/host/* CORS hardening", () => {
  test("rejects all proxy header classes and missing or non-loopback Host headers on host routes", async () => {
    const session = new SharedStreamSession({ publisher: { kind: "custom" } });
    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { port, localUrl } = await sidecar.start();
    try {
      const proxyHeaderCases: Array<Record<string, string>> = [
        { Forwarded: "for=203.0.113.1" },
        { Via: "1.1 synthetic-proxy" },
        { "X-Real-IP": "203.0.113.1" },
        { "X-Forwarded-Proto": "https" },
        { "X-Forwarded-Host": "public.example.test" },
        { "X-Forwarded-For": "203.0.113.1" },
        { "CF-Visitor": '{"scheme":"https"}' },
        { "CF-Connecting-IP": "203.0.113.1" },
        { "CF-Ray": "synthetic-ray-id" },
      ];

      for (const extraHeaders of proxyHeaderCases) {
        const res = await fetch(`${localUrl}/api/host/state`, {
          headers: {
            Authorization: `Bearer ${sidecar.hostToken}`,
            ...extraHeaders,
          },
        });
        expect(res.status).toBe(403);
        expect(res.headers.get("access-control-allow-origin")).toBeNull();
      }

      // Raw HTTP/1.0 request without Host header is rejected on /api/host/state and /host.
      const missingHostApi = await rawHttpRequest(
        port,
        `GET /api/host/state HTTP/1.0\r\nAuthorization: Bearer ${sidecar.hostToken}\r\n\r\n`,
      );
      expect(missingHostApi).toMatch(/^HTTP\/1\.[01] 403 /);
      expect(missingHostApi.toLowerCase()).not.toContain("access-control-allow-origin");

      const missingHostUi = await rawHttpRequest(port, "GET /host HTTP/1.0\r\n\r\n");
      expect(missingHostUi).toMatch(/^HTTP\/1\.[01] 403 /);
      expect(missingHostUi.toLowerCase()).not.toContain("access-control-allow-origin");

      // Non-loopback Host header is rejected.
      const badHostApi = await rawHttpRequest(
        port,
        `GET /api/host/state HTTP/1.1\r\nHost: attacker.example.test:${port}\r\nAuthorization: Bearer ${sidecar.hostToken}\r\nConnection: close\r\n\r\n`,
      );
      expect(badHostApi).toMatch(/^HTTP\/1\.[01] 403 /);
    } finally {
      await sidecar.close();
    }
  });

  test("omits wildcard CORS headers on combined-mode /api/host/* responses and OPTIONS preflight while keeping guest CORS", async () => {
    const session = new SharedStreamSession({ publisher: { kind: "custom" } });
    const sidecar = new PeekfeedSidecarServer({ session, port: 0, listenerMode: "combined" });
    const { localUrl } = await sidecar.start();
    try {
      const hostHeaders = {
        Authorization: `Bearer ${sidecar.hostToken}`,
        "Content-Type": "application/json",
      };

      const preflightHost = await fetch(`${localUrl}/api/host/state`, { method: "OPTIONS" });
      expect(preflightHost.status).toBe(204);
      expect(preflightHost.headers.get("access-control-allow-origin")).toBeNull();
      expect(preflightHost.headers.get("access-control-allow-headers")).toBeNull();

      const hostStateOk = await fetch(`${localUrl}/api/host/state`, { headers: hostHeaders });
      expect(hostStateOk.status).toBe(200);
      expect(hostStateOk.headers.get("access-control-allow-origin")).toBeNull();

      const hostUnauth = await fetch(`${localUrl}/api/host/state`);
      expect(hostUnauth.status).toBe(403);
      expect(hostUnauth.headers.get("access-control-allow-origin")).toBeNull();

      const hostBadJson = await fetch(`${localUrl}/api/host/disclosure`, {
        method: "POST",
        headers: hostHeaders,
        body: "{not-json",
      });
      expect(hostBadJson.status).toBe(400);
      expect(hostBadJson.headers.get("access-control-allow-origin")).toBeNull();

      const hostNotFound = await fetch(`${localUrl}/api/host/unknown-endpoint`, {
        headers: hostHeaders,
      });
      expect(hostNotFound.status).toBe(404);
      expect(hostNotFound.headers.get("access-control-allow-origin")).toBeNull();

      // Guest endpoints still allow CORS.
      const guestInfo = await fetch(`${localUrl}/api/info`);
      expect(guestInfo.status).toBe(200);
      expect(guestInfo.headers.get("access-control-allow-origin")).toBe("*");

      const guestPreflight = await fetch(`${localUrl}/api/info`, { method: "OPTIONS" });
      expect(guestPreflight.status).toBe(204);
      expect(guestPreflight.headers.get("access-control-allow-origin")).toBe("*");
    } finally {
      await sidecar.close();
    }
  });
});
