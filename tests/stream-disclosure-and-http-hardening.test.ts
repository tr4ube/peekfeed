import { describe, expect, spyOn, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import type { ProjectedStreamEvent, RawAttachment } from "../src/core/model.ts";
import {
  sanitizeProjectedEventForDisclosure,
  SharedStreamSession,
} from "../src/core/stream.ts";
import { SubagentTracker } from "../src/core/subagent.ts";
import { RemoteHttpStreamClient, serveMcpOverStdio } from "../src/mcp/server.ts";
import {
  isValidRawEvent,
  isValidRawEventBatch,
  PeekfeedSidecarServer,
} from "../src/server/http.ts";
import {
  PeekfeedLauncherServer,
  type ActiveShareSummary,
} from "../src/server/launcher.ts";
import { RedactionPipeline } from "../src/security/projection.ts";
import { renderGuestUiHtml } from "../src/index.ts";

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

      const readRetainedAtt = () => {
        const ev = session.getHostPreviewEvents({ afterSeq: 0 })[0];
        if (!ev || ev.kind !== "chat") throw new Error("Expected retained chat event");
        return ev.payload.attachments![0]!;
      };

      expect(notifications.length).toBe(1);
      expect(session.isAttachmentShared(att.id)).toBe(false);
      expect(readRetainedAtt().shared).toBe(false);
      expect(readRetainedAtt().url).toBeUndefined();
      expect(session.getAttachmentForGuest(guestId, att.id)).toBeUndefined();

      const afterRevoke = await fetch(`${localUrl}/api/stream/attachments/${att.id}`, {
        headers: guestHeaders,
      });
      expect(afterRevoke.status).toBe(403);

      // Re-applying auto_share does not silently undo explicit per-item revocation.
      session.setAttachmentPolicy("auto_share");
      expect(session.isAttachmentShared(att.id)).toBe(false);
      expect(readRetainedAtt().shared).toBe(false);
      expect(readRetainedAtt().url).toBeUndefined();

      // Re-approving explicitly restores access.
      const approveRes = await fetch(`${localUrl}/api/host/attachments/${att.id}/approve`, {
        method: "POST",
        headers: hostHeaders,
        body: "{}",
      });
      expect(approveRes.status).toBe(200);
      expect(session.isAttachmentShared(att.id)).toBe(true);
      expect(readRetainedAtt().shared).toBe(true);
      expect(readRetainedAtt().url).toBe(`/api/stream/attachments/${att.id}`);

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

    // Overflowing expiresAt + additionalMs or now + ttlMs is rejected on an active session
    // with a representable clock and strictly future initial expiry, leaving expiry unchanged.
    const activeClock = 1_700_000_000_000;
    const activeSession = new SharedStreamSession({
      publisher: { kind: "custom" },
      clock: () => activeClock,
      ttlMs: 10_000,
    });
    const activeOriginalExpiry = activeSession.getStream().expiresAt;
    expect(activeOriginalExpiry).toBe(activeClock + 10_000);
    expect(activeOriginalExpiry).toBeGreaterThan(activeClock);
    expect(activeSession.getState()).toBe("active");
    expect(activeSession.getHostPreviewStatus().state).toBe("active");

    for (const overflowing of [
      Number.MAX_VALUE,
      Number.POSITIVE_INFINITY,
      8_640_000_000_000_000,
      8_640_000_000_000_001,
    ]) {
      expect(() => activeSession.extendTtl(overflowing)).toThrow("additionalMs must be positive");
      expect(activeSession.getStream().expiresAt).toBe(activeOriginalExpiry);
      expect(activeSession.getState()).toBe("active");

      expect(() => activeSession.setTtlFromNow(overflowing)).toThrow("ttlMs must be a positive number");
      expect(activeSession.getStream().expiresAt).toBe(activeOriginalExpiry);
      expect(activeSession.getState()).toBe("active");
    }

    // Boundary check near MAX_JS_DATE_MS: session is strictly active, +1ms over max fails while exact max succeeds.
    const nearMaxClock = 8_640_000_000_000_000 - 10_000;
    const nearMaxSession = new SharedStreamSession({
      publisher: { kind: "custom" },
      clock: () => nearMaxClock,
      ttlMs: 5_000,
    });
    expect(nearMaxSession.getState()).toBe("active");
    expect(nearMaxSession.getHostPreviewStatus().state).toBe("active");
    expect(nearMaxSession.getStream().expiresAt).toBe(nearMaxClock + 5_000);
    expect(() => nearMaxSession.extendTtl(5_001)).toThrow("additionalMs must be positive");
    expect(nearMaxSession.getStream().expiresAt).toBe(nearMaxClock + 5_000);
    expect(() => nearMaxSession.setTtlFromNow(10_001)).toThrow("ttlMs must be a positive number");
    expect(nearMaxSession.getStream().expiresAt).toBe(nearMaxClock + 5_000);
    expect(nearMaxSession.extendTtl(5_000)).toBe(8_640_000_000_000_000);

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

  test("GET /api/stream/events clamps limit=0, -1, NaN, and >500 properly", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
    });
    for (let i = 1; i <= 525; i++) {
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
      expect(((await huge.json()) as { events: unknown[] }).events).toHaveLength(500);
    } finally {
      await sidecar.close();
    }
  });

  test("GET /api/stream/events paginates 201+ and 501+ retained events and disclosure resyncs completely with limit=500", async () => {
    const paginateBacklog = async (
      localUrl: string,
      headers: Record<string, string>,
      pageLimit = 500,
    ): Promise<{ events: ProjectedStreamEvent[]; cursors: number[] }> => {
      let cursor = 0;
      const collected: ProjectedStreamEvent[] = [];
      const cursors: number[] = [];
      for (let page = 0; page < 10; page += 1) {
        const res = await fetch(
          `${localUrl}/api/stream/events?afterSeq=${cursor}&limit=${pageLimit}`,
          { headers },
        );
        expect(res.status).toBe(200);
        const body = (await res.json()) as {
          events: ProjectedStreamEvent[];
          nextCursor: number;
        };
        collected.push(...body.events);
        cursors.push(body.nextCursor);
        if (body.events.length < pageLimit || body.nextCursor <= cursor) {
          break;
        }
        cursor = body.nextCursor;
      }
      return { events: collected, cursors };
    };

    // Case A: 260 retained events (201..499 range) must NOT stop prematurely at 200.
    const session260 = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
    });
    for (let i = 1; i <= 260; i++) {
      expect(
        session260.ingest({ id: `m-${i}`, ts: i * 1000, kind: "goal_update", goal: `Step ${i}` }).status,
      ).toBe("emitted");
    }
    const sidecar260 = new PeekfeedSidecarServer({ session: session260, port: 0 });
    const { localUrl: url260 } = await sidecar260.start();
    try {
      const knock = await fetch(`${url260}/api/knock`, { method: "POST" });
      const { guestToken } = (await knock.json()) as { guestToken: string };
      const { events, cursors } = await paginateBacklog(url260, {
        Authorization: `Bearer ${guestToken}`,
      });
      expect(events).toHaveLength(260);
      expect(events[0]!.seq).toBe(1);
      expect(events[events.length - 1]!.seq).toBe(260);
      expect(cursors).toEqual([260]);
    } finally {
      await sidecar260.close();
    }

    // Case B: 1025 retained mixed events (501+ multi-page) + disclosure resync across levels.
    const session1025 = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat" },
      maxBufferedEvents: 2000,
    });
    let expectedChatCount = 0;
    let expectedActivityCount = 0;
    for (let i = 1; i <= 1025; i++) {
      if (i % 2 === 0) {
        expectedChatCount += 1;
        expect(
          session1025.ingest({
            id: `chat-${i}`,
            ts: i * 1000,
            kind: "message",
            role: "assistant",
            text: `Synthetic chat ${i}`,
          }).status,
        ).toBe("emitted");
      } else {
        expectedActivityCount += 1;
        expect(
          session1025.ingest({
            id: `tool-${i}`,
            ts: i * 1000,
            kind: "tool_call",
            toolName: "Read",
            summary: `Read file ${i}`,
          }).status,
        ).toBe("emitted");
      }
    }
    const sidecar1025 = new PeekfeedSidecarServer({ session: session1025, port: 0 });
    const { localUrl: url1025 } = await sidecar1025.start();
    try {
      const knock = await fetch(`${url1025}/api/knock`, { method: "POST" });
      const { guestToken } = (await knock.json()) as { guestToken: string };
      const headers = { Authorization: `Bearer ${guestToken}` };

      // Full backlog across 3 pages: 500 + 500 + 25.
      const full = await paginateBacklog(url1025, headers);
      expect(full.events).toHaveLength(1025);
      expect(full.cursors).toEqual([500, 1000, 1025]);
      expect(full.events.map((e) => e.seq)).toEqual(
        Array.from({ length: 1025 }, (_, idx) => idx + 1),
      );

      // Disclosure resync -> chat_only (512 chat events across 2 pages: 500 + 12).
      session1025.setDisclosure({ level: "chat_only" });
      const chatOnly = await paginateBacklog(url1025, headers);
      expect(chatOnly.events).toHaveLength(expectedChatCount);
      expect(chatOnly.events.every((e) => e.kind === "chat")).toBe(true);
      expect(chatOnly.cursors).toEqual([1000, 1024]);

      // Disclosure resync -> activity_only (513 activity events across 2 pages: 500 + 13).
      session1025.setDisclosure({ level: "activity_only" });
      const activityOnly = await paginateBacklog(url1025, headers);
      expect(activityOnly.events).toHaveLength(expectedActivityCount);
      expect(activityOnly.events.every((e) => e.kind === "activity")).toBe(true);
      expect(activityOnly.cursors).toEqual([999, 1025]);

      // Disclosure resync -> back to activity_plus_chat restores all 1025 events.
      session1025.setDisclosure({ level: "activity_plus_chat" });
      const restored = await paginateBacklog(url1025, headers);
      expect(restored.events).toHaveLength(1025);
      expect(restored.cursors).toEqual([500, 1000, 1025]);
    } finally {
      await sidecar1025.close();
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

  test("rejects malformed event kinds and nested fields atomically with HTTP 400 and zero partial ingestion", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
    });
    const { guestId } = session.knock({ guestName: "AtomicObserver" });
    const deliveredIds: string[] = [];
    const unsubscribe = session.subscribeGuest(guestId, (ev) => deliveredIds.push(ev.id));

    // Seed one baseline event so we can assert history stays strictly unchanged on rejection.
    expect(
      session.ingest({ id: "seed-1", ts: 500, kind: "goal_update", goal: "Baseline goal" }).status,
    ).toBe("emitted");
    deliveredIds.length = 0;

    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();
    try {
      const hostHeaders = {
        Authorization: `Bearer ${sidecar.hostToken}`,
        "Content-Type": "application/json",
      };

      const validPrefixEvent = {
        id: "should-never-ingest",
        ts: 1000,
        kind: "goal_update",
        goal: "Must not leak via partial ingestion",
      };

      const malformedEvents: unknown[] = [
        // goal_update missing or non-string or blank goal
        { id: "bad-goal-missing", ts: 1001, kind: "goal_update" },
        { id: "bad-goal-empty", ts: 1001, kind: "goal_update", goal: "   " },
        { id: "bad-goal-type", ts: 1001, kind: "goal_update", goal: 42 },
        // message invalid role / text / speaker / attachments / isMemory
        { id: "bad-msg-role", ts: 1002, kind: "message", role: "admin", text: "hi" },
        { id: "bad-msg-text", ts: 1002, kind: "message", role: "user", text: 123 },
        { id: "bad-msg-speaker-type", ts: 1002, kind: "message", role: "user", text: "hi", speaker: "bob" },
        { id: "bad-msg-speaker-name", ts: 1002, kind: "message", role: "user", text: "hi", speaker: { name: "", kind: "human" } },
        { id: "bad-msg-speaker-kind", ts: 1002, kind: "message", role: "user", text: "hi", speaker: { name: "Bob", kind: "alien" } },
        { id: "bad-msg-speaker-id", ts: 1002, kind: "message", role: "user", text: "hi", speaker: { name: "Bob", kind: "human", id: 99 } },
        { id: "bad-msg-att-not-array", ts: 1002, kind: "message", role: "user", text: "hi", attachments: "oops" },
        { id: "bad-msg-att-null", ts: 1002, kind: "message", role: "user", text: "hi", attachments: [null] },
        { id: "bad-msg-att-name", ts: 1002, kind: "message", role: "user", text: "hi", attachments: [{ id: "a1", name: 123, mimeType: "text/plain", kind: "file" }] },
        { id: "bad-msg-att-kind", ts: 1002, kind: "message", role: "user", text: "hi", attachments: [{ id: "a1", name: "a.txt", mimeType: "text/plain", kind: "video" }] },
        { id: "bad-msg-att-summary", ts: 1002, kind: "message", role: "user", text: "hi", attachments: [{ id: "a1", name: "a.txt", mimeType: "text/plain", kind: "file", summary: 7 }] },
        { id: "bad-msg-memory", ts: 1002, kind: "message", role: "user", text: "hi", isMemory: "yes" },
        // tool_call missing/invalid toolName, summary, or optional string fields
        { id: "bad-tool-name", ts: 1003, kind: "tool_call", toolName: "", summary: "ok" },
        { id: "bad-tool-summary", ts: 1003, kind: "tool_call", toolName: "Read", summary: null },
        { id: "bad-tool-filepath", ts: 1003, kind: "tool_call", toolName: "Read", summary: "ok", filePath: 123 },
        { id: "bad-tool-stdout", ts: 1003, kind: "tool_call", toolName: "Bash", summary: "ok", rawStdout: ["line"] },
        // file_change missing/invalid filePath, changeType, or optional string fields
        { id: "bad-fc-path", ts: 1004, kind: "file_change", filePath: "", changeType: "modify" },
        { id: "bad-fc-type", ts: 1004, kind: "file_change", filePath: "src/a.ts", changeType: "touch" },
        { id: "bad-fc-patch", ts: 1004, kind: "file_change", filePath: "src/a.ts", changeType: "modify", diffPatch: 42 },
        // subagent_event missing/invalid required fields or touchedFiles
        { id: "bad-sub-parent", ts: 1005, kind: "subagent_event", parentEventId: "", childId: "c1", title: "Worker", status: "running" },
        { id: "bad-sub-child", ts: 1005, kind: "subagent_event", parentEventId: "p1", childId: 1, title: "Worker", status: "running" },
        { id: "bad-sub-title", ts: 1005, kind: "subagent_event", parentEventId: "p1", childId: "c1", title: "", status: "running" },
        { id: "bad-sub-status", ts: 1005, kind: "subagent_event", parentEventId: "p1", childId: "c1", title: "Worker", status: "paused" },
        { id: "bad-sub-touched-not-array", ts: 1005, kind: "subagent_event", parentEventId: "p1", childId: "c1", title: "Worker", status: "done", touchedFiles: "src/a.ts" },
        { id: "bad-sub-touched-item", ts: 1005, kind: "subagent_event", parentEventId: "p1", childId: "c1", title: "Worker", status: "done", touchedFiles: ["src/a.ts", 42] },
        { id: "bad-sub-transcript", ts: 1005, kind: "subagent_event", parentEventId: "p1", childId: "c1", title: "Worker", status: "done", rawTranscript: { text: "no" } },
        // malformed context
        { id: "bad-ctx-type", ts: 1006, kind: "goal_update", goal: "ok", context: "repo" },
        { id: "bad-ctx-repo", ts: 1006, kind: "goal_update", goal: "ok", context: { repoPath: 123 } },
        { id: "bad-ctx-extra", ts: 1006, kind: "goal_update", goal: "ok", context: { extraPaths: ["ok", 99] } },
        { id: "bad-ctx-overflow", ts: 1006, kind: "goal_update", goal: "ok", context: { observedPathsOverflowed: "true" } },
        { id: "bad-ctx-overflow-false", ts: 1006, kind: "goal_update", goal: "ok", context: { observedPathsOverflowed: false } },
      ];

      for (const badEvent of malformedEvents) {
        for (const endpoint of ["/api/host/ingest-batch", "/api/host/ingest"]) {
          const res = await fetch(`${localUrl}${endpoint}`, {
            method: "POST",
            headers: hostHeaders,
            body: JSON.stringify({ events: [validPrefixEvent, badEvent] }),
          });
          expect(res.status).toBe(400);
        }

        // Single-event /api/host/ingest also rejects malformed events.
        const singleRes = await fetch(`${localUrl}/api/host/ingest`, {
          method: "POST",
          headers: hostHeaders,
          body: JSON.stringify(badEvent),
        });
        expect(singleRes.status).toBe(400);
      }

      // Stream history and live guest deliveries must be completely unchanged!
      expect(session.getHostPreviewEvents().map((e) => e.id)).toEqual(["seed-1"]);
      expect(session.getHostPreviewStatus().currentGoal).toBe("Baseline goal");
      expect(session.getHostPreviewStatus().latestSeq).toBe(1);
      expect(deliveredIds).toEqual([]);

      // Valid batch covering all 5 kinds with optional nested fields succeeds cleanly.
      const validAllKinds = await fetch(`${localUrl}/api/host/ingest-batch`, {
        method: "POST",
        headers: hostHeaders,
        body: JSON.stringify({
          events: [
            {
              id: "ok-goal",
              ts: 2001,
              kind: "goal_update",
              goal: "All kinds valid",
              context: { repoPath: "/workspace/repo", branch: "main", extraPaths: ["/workspace/repo/src"] },
            },
            {
              id: "ok-msg",
              ts: 2002,
              kind: "message",
              role: "user",
              speaker: { name: "Alice", kind: "human", id: "u-1" },
              text: "",
              attachments: [makeAttachment("sample.txt", "synthetic")],
              isMemory: false,
            },
            {
              id: "ok-tool",
              ts: 2003,
              kind: "tool_call",
              toolName: "Read",
              summary: "",
              filePath: "src/index.ts",
              command: "cat src/index.ts",
            },
            {
              id: "ok-fc",
              ts: 2004,
              kind: "file_change",
              filePath: "src/index.ts",
              changeType: "modify",
              diffSummary: "1 line changed",
            },
            {
              id: "ok-sub",
              ts: 2005,
              kind: "subagent_event",
              parentEventId: "ok-tool",
              childId: "child-1",
              title: "Helper",
              status: "done",
              touchedFiles: ["src/index.ts"],
              summary: "Done",
            },
          ],
        }),
      });
      expect(validAllKinds.status).toBe(200);
      expect(session.getHostPreviewEvents().map((e) => e.id)).toEqual([
        "seed-1",
        "ok-goal",
        "ok-msg",
        "ok-tool",
        "ok-fc",
        "ok-sub",
      ]);

      // context.observedPathsOverflowed: true matches the model schema and passes HTTP validation.
      const overflowTrueRes = await fetch(`${localUrl}/api/host/ingest`, {
        method: "POST",
        headers: hostHeaders,
        body: JSON.stringify({
          id: "ok-overflow-true",
          ts: 2006,
          kind: "goal_update",
          goal: "Overflow true allowed by schema",
          context: { observedPathsOverflowed: true },
        }),
      });
      expect(overflowTrueRes.status).toBe(200);
    } finally {
      unsubscribe();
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

function createGuestUiHarness(
  fetchHandler: (url: string, opts?: RequestInit) => Promise<{
    ok: boolean;
    status: number;
    json: () => Promise<unknown>;
  }>,
  options?: {
    ogTitle?: string;
    ogDescription?: string;
    documentTitle?: string;
  },
) {
  const html = renderGuestUiHtml({ shareUrl: "https://guest.example.test" });
  const scripts = Array.from(html.matchAll(/<script>([\s\S]*?)<\/script>/g), (m) => m[1] ?? "");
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

  const makeEl = (id = "") => {
    const attrs = new Map<string, string>();
    const listeners = new Map<string, Array<(ev?: unknown) => void>>();
    return {
      id,
      className: "",
      classList: makeClassList(),
      textContent: "",
      innerHTML: "",
      value: "",
      title: "",
      disabled: false,
      style: {} as Record<string, string>,
      dataset: {} as Record<string, string>,
      setAttribute: (k: string, v: string) => {
        attrs.set(k, String(v));
      },
      getAttribute: (k: string) => attrs.get(k) ?? "",
      addEventListener: (type: string, fn: (ev?: unknown) => void) => {
        const list = listeners.get(type) ?? [];
        list.push(fn);
        listeners.set(type, list);
      },
      dispatchEvent: (type: string, ev?: unknown) => {
        for (const fn of listeners.get(type) ?? []) fn(ev);
      },
      querySelectorAll: () => [],
      appendChild: () => {},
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

  const eventSources: Array<{
    url: string;
    closed: boolean;
    emit: (type: string, data?: unknown) => void;
    close: () => void;
  }> = [];

  class FakeEventSource {
    readonly url: string;
    private readonly listeners = new Map<string, Array<(ev: { data: string }) => void>>();
    private readonly record: {
      url: string;
      closed: boolean;
      emit: (type: string, data?: unknown) => void;
      close: () => void;
    };
    constructor(url: string) {
      this.url = url;
      this.record = {
        url,
        closed: false,
        emit: (type: string, data?: unknown) => {
          const handlers = this.listeners.get(type) ?? [];
          const payload = { data: data === undefined ? "" : JSON.stringify(data) };
          for (const h of handlers) h(payload);
        },
        close: () => {
          this.record.closed = true;
        },
      };
      eventSources.push(this.record);
    }
    addEventListener(type: string, fn: (ev: { data: string }) => void) {
      const list = this.listeners.get(type) ?? [];
      list.push(fn);
      this.listeners.set(type, list);
    }
    close() {
      this.record.closed = true;
    }
  }

  const metaTags = new Map<string, { content: string; setAttribute: (k: string, v: string) => void; getAttribute: (k: string) => string }>();
  const initMeta = (prop: string, initialContent: string) => {
    const tag = {
      content: initialContent,
      setAttribute: (k: string, v: string) => {
        if (k === "content") tag.content = String(v);
      },
      getAttribute: (k: string) => (k === "content" ? tag.content : ""),
    };
    metaTags.set(prop, tag);
  };
  initMeta("og:title", options?.ogTitle ?? "peekfeed — Shared Session");
  initMeta("og:description", options?.ogDescription ?? "Read-only live agent session");

  const fakeDoc = {
    title: options?.documentTitle ?? "peekfeed — Shared Session",
    visibilityState: "visible",
    body: { dataset: { shareUrl: "https://guest.example.test" } },
    documentElement: { scrollHeight: 1200 },
    getElementById: (id: string) => getEl(id),
    querySelector: (selector: string) => {
      const match = /^meta\[property="([^"]+)"\]$/.exec(selector);
      return match ? (metaTags.get(match[1]!) ?? null) : null;
    },
    querySelectorAll: () => [],
    addEventListener: () => {},
    createElement: () => makeEl(),
  };

  const windowListeners = new Map<string, Array<(ev?: unknown) => void>>();
  const fakeWin = {
    scrollY: 1200,
    innerHeight: 800,
    addEventListener: (type: string, fn: (ev?: unknown) => void) => {
      const list = windowListeners.get(type) ?? [];
      list.push(fn);
      windowListeners.set(type, list);
    },
    scrollTo: () => {},
  };

  let nextTimerId = 1;
  const scheduledTimeouts = new Map<number, { fn: () => void; ms: number }>();
  const scheduledIntervals = new Map<number, { fn: () => void; ms: number }>();
  const fakeSetTimeout = (fn: () => void, ms: number) => {
    const id = nextTimerId++;
    scheduledTimeouts.set(id, { fn, ms });
    return id;
  };
  const fakeClearTimeout = (id: number) => {
    scheduledTimeouts.delete(id);
  };
  const fakeSetInterval = (fn: () => void, ms: number) => {
    const id = nextTimerId++;
    scheduledIntervals.set(id, { fn, ms });
    return id;
  };
  const fakeClearInterval = (id: number) => {
    scheduledIntervals.delete(id);
  };

  const instrumented = `${scriptBody}
  return {
    getReceived: () => received,
    getMaxSeq: () => maxSeenSeq,
    getSyncEpoch: () => syncEpoch,
    getSelectedFileFilter: () => selectedFileFilter,
    getActiveResyncLiveBuffer: () => activeResyncLiveBuffer,
    getResyncLimits: () => ({
      maxEvents: MAX_RESYNC_LIVE_BUFFER_EVENTS,
      maxBytes: MAX_RESYNC_LIVE_BUFFER_BYTES,
      fetchTimeoutMs: DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS,
    }),
    toggleFileFilter,
    fetchAuthorizedBacklog,
    resyncAfterDisclosureChange,
    refreshStatus,
    pollIncrementalEvents,
    applyStatusSnapshot,
    upsertEventRecord,
  };`;

  const normalizedFetchHandler = (url: string, init?: { headers?: Record<string, string>; signal?: AbortSignal }) => {
    try {
      const parsed = new URL(url, "https://guest.example.test");
      if (parsed.origin === "https://guest.example.test") {
        return fetchHandler(`${parsed.pathname}${parsed.search}`, init);
      }
    } catch {
      // Fall through to raw URL.
    }
    return fetchHandler(url, init);
  };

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
    { origin: "https://guest.example.test", href: "https://guest.example.test/" },
    { clipboard: { writeText: async () => {} } },
    normalizedFetchHandler,
    FakeEventSource,
    Date,
    fakeSetTimeout,
    fakeClearTimeout,
    fakeSetInterval,
    fakeClearInterval,
    class {},
    class {},
  ) as {
    getReceived: () => Array<{
      id?: string;
      seq: number;
      firstSeq?: number;
      latestSeq?: number;
      kind: string;
      payload: Record<string, unknown>;
    }>;
    getMaxSeq: () => number;
    getSyncEpoch: () => number;
    getSelectedFileFilter: () => string | null;
    getActiveResyncLiveBuffer: () => {
      items: Array<{ ev: unknown; revision: number | null }>;
      bytes: number;
      overflowed: boolean;
      maxCount: number;
      maxBytes: number;
    } | null;
    getResyncLimits: () => {
      maxEvents: number;
      maxBytes: number;
      fetchTimeoutMs: number;
    };
    toggleFileFilter: (filePath: string) => void;
    fetchAuthorizedBacklog: (
      activeEpoch: number,
      opts?: { authoritative?: boolean; maxPages?: number },
    ) => Promise<{ aborted: boolean; totalAdded: number; status?: number }>;
    resyncAfterDisclosureChange: (epoch?: number, retryAttempt?: number) => Promise<void>;
    refreshStatus: () => Promise<void>;
    pollIncrementalEvents: (opts?: { waitMs?: number }) => Promise<void>;
    applyStatusSnapshot: (st: Record<string, unknown>, opts?: { fromResync?: boolean }) => void;
    upsertEventRecord: (
      list: unknown[],
      byId: Map<string, unknown>,
      seenNoIdSeqs: Set<string>,
      ev: unknown,
      opts?: { replaceSameSeq?: boolean; authoritative?: boolean },
    ) => { changed: boolean; isNew: boolean; latestSeq: number | null };
  };

  const timers = {
    getPendingTimeouts: () =>
      Array.from(scheduledTimeouts.entries()).map(([id, entry]) => ({ id, ms: entry.ms })),
    runTimeout: (id: number) => {
      const entry = scheduledTimeouts.get(id);
      if (!entry) return false;
      scheduledTimeouts.delete(id);
      entry.fn();
      return true;
    },
    runMatchingTimeout: (predicate: (ms: number) => boolean) => {
      const entries = Array.from(scheduledTimeouts.entries()).reverse();
      for (const [id, entry] of entries) {
        if (predicate(entry.ms)) {
          scheduledTimeouts.delete(id);
          entry.fn();
          return true;
        }
      }
      return false;
    },
    getPendingIntervalCount: () => scheduledIntervals.size,
    triggerWindowEvent: (type: string, event?: unknown) => {
      for (const fn of windowListeners.get(type) ?? []) fn(event);
    },
  };

  const doc = {
    getTitle: () => fakeDoc.title,
    getMeta: (prop: string) => metaTags.get(prop)?.content ?? "",
  };

  return { api, getEl, eventSources, timers, doc };
}

describe("Viewer disclosure resync and backlog pagination hardening", () => {
  test("authoritative disclosure resync replaces cached same-seq subagent payloads (stripping toolLog) and drops unauthorized cached events", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
    });
    session.expandSubagent("child-sub-1");
    const subIngest = session.ingest({
      id: "sub-ev-1",
      ts: 1_700_000_001_000,
      kind: "subagent_event",
      parentEventId: "parent-1",
      childId: "child-sub-1",
      title: "Worker Subagent",
      status: "done",
      touchedFiles: ["src/web/ui.ts"],
      summary: "Finished task",
      rawTranscript: "SYNTHETIC_TRANSCRIPT_SHOULD_VANISH",
      rawToolLog: "SYNTHETIC_TOOLLOG_SHOULD_VANISH",
    });
    expect(subIngest.status).toBe("emitted");

    let guestId = "";
    const { api, getEl, eventSources } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "Viewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "synthetic-guest-token-503",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        return {
          ok: true,
          status: 200,
          json: async () => session.getStatusForGuest(guestId),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        const events = session.getRecentEventsForGuest(guestId, {
          afterSeq,
          limit,
          direction: "forward",
        });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 20));
    expect(eventSources.length).toBe(1);
    const es = eventSources[0]!;

    // Simulate initial SSE disclosure + a previously cached event that will later be absent from the authoritative backlog.
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: session.getDisclosureRevision(),
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });
    es.emit("stream_event", {
      id: "stale-revoked-ev",
      seq: 2,
      ts: 1_700_000_002_000,
      kind: "activity",
      payload: { toolName: "Bash", summary: "Stale unauthorized event", suppressedFields: [] },
      redactions: { count: 0, categories: [] },
    });

    // Before collapse: cached subagent_summary has toolLog and transcript at seq 1.
    const beforeSub = api.getReceived().find((e) => e.id === "sub-ev-1");
    expect(beforeSub).toBeDefined();
    expect(beforeSub!.seq).toBe(1);
    expect(beforeSub!.payload.toolLog).toBe("SYNTHETIC_TOOLLOG_SHOULD_VANISH");
    expect(beforeSub!.payload.transcript).toBe("SYNTHETIC_TRANSCRIPT_SHOULD_VANISH");
    expect(getEl("g-feed").innerHTML).toContain("SYNTHETIC_TOOLLOG_SHOULD_VANISH");
    expect(api.getReceived().some((e) => e.id === "stale-revoked-ev")).toBe(true);

    // Host collapses the subagent: server now serves sanitized sub-ev-1 at the EXACT SAME seq (1) without toolLog/transcript.
    session.collapseSubagent("child-sub-1");
    const serverAfterCollapse = session.getRecentEventsForGuest(guestId, { afterSeq: 0, direction: "forward" });
    expect(serverAfterCollapse.length).toBe(1);
    expect(serverAfterCollapse[0]!.seq).toBe(1);
    expect(serverAfterCollapse[0]!.kind).toBe("subagent_summary");
    expect((serverAfterCollapse[0]!.payload as Record<string, unknown>).toolLog).toBeUndefined();

    // SSE emits disclosure change (same level "activity_plus_chat") -> triggers resyncAfterDisclosureChange.
    es.emit("disclosure", {
      level: "activity_plus_chat",
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });
    await new Promise((r) => setTimeout(r, 30));

    // After resync: same-seq sub-ev-1 payload is replaced so toolLog and transcript are completely gone,
    // and the unauthorized cached event ("stale-revoked-ev") is removed.
    const afterEvents = api.getReceived();
    expect(afterEvents.map((e) => e.id)).toEqual(["sub-ev-1"]);
    const afterSub = afterEvents[0]!;
    expect(afterSub.seq).toBe(1);
    expect(afterSub.payload.logsHidden).toBe(true);
    expect(afterSub.payload.toolLog).toBeUndefined();
    expect("toolLog" in afterSub.payload).toBe(false);
    expect(afterSub.payload.transcript).toBeUndefined();
    expect("transcript" in afterSub.payload).toBe(false);
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_TOOLLOG_SHOULD_VANISH");
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_TRANSCRIPT_SHOULD_VANISH");
    expect(getEl("g-feed").innerHTML).not.toContain("Stale unauthorized event");
    expect(getEl("g-feed").innerHTML).toContain("詳細ログはホスト設定により非公開");
  });

  test("fetchAuthorizedBacklog paginates >5,000 events across >10 pages, handles smaller server page caps, and marks aborted when hitting maxPages", async () => {
    const totalEvents = 5_005;
    const allEvents: ProjectedStreamEvent[] = Array.from({ length: totalEvents }, (_, idx) => ({
      id: `ev-${idx + 1}`,
      seq: idx + 1,
      ts: 1_700_000_000_000 + idx,
      kind: "activity",
      payload: {
        toolName: "Read",
        summary: `Step ${idx + 1}`,
        suppressedFields: [],
      },
      redactions: { count: 0, categories: [] },
    }));

    let serverPageCap = 500;
    let activeDataset: ProjectedStreamEvent[] = [];
    let backlogPageRequests = 0;

    const { api } = createGuestUiHarness(async (url) => {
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
          status: 200,
          json: async () => ({ guestId: "g-page", guestToken: "tok-page", state: "approved" }),
        };
      }
      if (url === "/api/stream/status") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            state: "active",
            admissionMode: "auto",
            remainingMs: 600_000,
            publisher: { kind: "custom" },
            disclosure: { level: "activity_plus_chat" },
            allowedGuestViews: ["all", "chat_only", "activity_only"],
            activeFiles: [],
          }),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        backlogPageRequests += 1;
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const requestedLimit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        const effectiveLimit = Math.min(requestedLimit, serverPageCap);
        const page = activeDataset.filter((e) => e.seq > afterSeq).slice(0, effectiveLimit);
        const nextCursor = page.length > 0 ? page[page.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events: page,
            nextCursor,
            disclosureLevel: "activity_plus_chat",
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 20));

    // Part A: 5,005 events across 11 non-empty pages + 1 empty terminating page (server cap 500).
    activeDataset = allEvents;
    serverPageCap = 500;
    backlogPageRequests = 0;
    const fullResult = await api.fetchAuthorizedBacklog(api.getSyncEpoch(), { authoritative: true });
    expect(fullResult.aborted).toBe(false);
    expect(fullResult.totalAdded).toBe(totalEvents);
    expect(backlogPageRequests).toBe(12);
    expect(api.getReceived().length).toBe(totalEvents);
    expect(api.getReceived()[0]!.id).toBe("ev-1");
    expect(api.getReceived()[totalEvents - 1]!.id).toBe(`ev-${totalEvents}`);
    expect(api.getMaxSeq()).toBe(totalEvents);

    // Part B: Smaller server page cap (100 < client requested limit 500) still paginates to completion.
    activeDataset = allEvents.slice(0, 350);
    serverPageCap = 100;
    backlogPageRequests = 0;
    const smallCapResult = await api.fetchAuthorizedBacklog(api.getSyncEpoch(), { authoritative: true });
    expect(smallCapResult.aborted).toBe(false);
    expect(smallCapResult.totalAdded).toBe(350);
    expect(backlogPageRequests).toBe(5); // 100 + 100 + 100 + 50 + 0
    expect(api.getReceived().length).toBe(350);
    expect(api.getReceived()[349]!.id).toBe("ev-350");

    // Part C: Hitting the page safety ceiling returns aborted: true and preserves prior received state.
    activeDataset = allEvents;
    serverPageCap = 500;
    const cappedResult = await api.fetchAuthorizedBacklog(api.getSyncEpoch(), {
      authoritative: true,
      maxPages: 3,
    });
    expect(cappedResult.aborted).toBe(true);
    expect(api.getReceived().length).toBe(350);
  });

  test("resyncAfterDisclosureChange fails closed immediately on HTTP 503 backlog failure and recovers authorized content on bounded retry", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
    });
    session.expandSubagent("child-revoked");
    session.expandSubagent("child-still-authorized");

    expect(
      session.ingest({
        id: "sub-revoked",
        ts: 1_700_000_001_000,
        kind: "subagent_event",
        parentEventId: "p-1",
        childId: "child-revoked",
        title: "Revoked Worker",
        status: "done",
        summary: "Revoked summary stays",
        rawTranscript: "SYNTHETIC_REVOKED_TRANSCRIPT_503",
        rawToolLog: "SYNTHETIC_REVOKED_TOOLLOG_503",
      }).status,
    ).toBe("emitted");

    expect(
      session.ingest({
        id: "sub-authorized",
        ts: 1_700_000_002_000,
        kind: "subagent_event",
        parentEventId: "p-2",
        childId: "child-still-authorized",
        title: "Authorized Worker",
        status: "done",
        summary: "Authorized summary stays",
        rawTranscript: "SYNTHETIC_AUTHORIZED_TRANSCRIPT_RECOVER",
        rawToolLog: "SYNTHETIC_AUTHORIZED_TOOLLOG_RECOVER",
      }).status,
    ).toBe("emitted");

    let guestId = "";
    let failEventsWith503 = false;
    let eventsRequests = 0;

    const { api, getEl, eventSources, timers } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "Viewer503" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "synthetic-guest-token-503",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        return {
          ok: true,
          status: 200,
          json: async () => session.getStatusForGuest(guestId),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        eventsRequests += 1;
        if (failEventsWith503) {
          return {
            ok: false,
            status: 503,
            json: async () => ({ error: "Temporarily unavailable" }),
          };
        }
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        const events = session.getRecentEventsForGuest(guestId, {
          afterSeq,
          limit,
          direction: "forward",
        });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 20));
    expect(eventSources.length).toBe(1);
    const es = eventSources[0]!;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    // Initially both subagents have their toolLog and transcript cached and rendered.
    expect(api.getReceived().find((e) => e.id === "sub-revoked")?.payload.toolLog).toBe(
      "SYNTHETIC_REVOKED_TOOLLOG_503",
    );
    expect(api.getReceived().find((e) => e.id === "sub-authorized")?.payload.toolLog).toBe(
      "SYNTHETIC_AUTHORIZED_TOOLLOG_RECOVER",
    );
    expect(getEl("g-feed").innerHTML).toContain("SYNTHETIC_REVOKED_TOOLLOG_503");
    expect(getEl("g-feed").innerHTML).toContain("SYNTHETIC_REVOKED_TRANSCRIPT_503");

    // Host collapses child-revoked while backlog endpoint fails with HTTP 503.
    session.collapseSubagent("child-revoked");
    failEventsWith503 = true;
    const reqsBefore503 = eventsRequests;

    es.emit("disclosure", {
      level: "activity_plus_chat",
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    // BEFORE even awaiting network completion, fail-closed invalidation has already cleared cached unverified items and re-rendered!
    expect(api.getReceived()).toHaveLength(0);
    expect(getEl("g-feed").innerHTML).toContain("Refreshing view…");
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_REVOKED_TOOLLOG_503");
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_REVOKED_TRANSCRIPT_503");

    await new Promise((r) => setTimeout(r, 25));
    expect(eventsRequests).toBeGreaterThan(reqsBefore503);

    // After the 503 abort, fail-closed state persists with zero leaked items in cache or rendered feed,
    // and a short backoff retry timer (300ms) is scheduled.
    expect(api.getReceived()).toHaveLength(0);
    expect(getEl("g-feed").innerHTML).toContain("Refreshing view…");
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_REVOKED_TOOLLOG_503");
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_REVOKED_TRANSCRIPT_503");
    expect(timers.getPendingTimeouts().some((t) => t.ms === 300)).toBe(true);

    // Server recovers (HTTP 200) -> fire the scheduled retry timer.
    failEventsWith503 = false;
    expect(timers.runMatchingTimeout((ms) => ms === 300)).toBe(true);
    await new Promise((r) => setTimeout(r, 25));

    // Revoked subagent stays redacted while authorized subagent content is recovered!
    const recoveredRevoked = api.getReceived().find((e) => e.id === "sub-revoked");
    expect(recoveredRevoked!.payload.logsHidden).toBe(true);
    expect("toolLog" in recoveredRevoked!.payload).toBe(false);
    expect("transcript" in recoveredRevoked!.payload).toBe(false);
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_REVOKED_TOOLLOG_503");
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_REVOKED_TRANSCRIPT_503");

    const recoveredAuthorized = api.getReceived().find((e) => e.id === "sub-authorized");
    expect(recoveredAuthorized!.payload.logsHidden).toBe(false);
    expect(recoveredAuthorized!.payload.toolLog).toBe("SYNTHETIC_AUTHORIZED_TOOLLOG_RECOVER");
    expect(recoveredAuthorized!.payload.transcript).toBe("SYNTHETIC_AUTHORIZED_TRANSCRIPT_RECOVER");
    expect(getEl("g-feed").innerHTML).toContain("SYNTHETIC_AUTHORIZED_TOOLLOG_RECOVER");
    expect(getEl("g-feed").innerHTML).toContain("SYNTHETIC_AUTHORIZED_TRANSCRIPT_RECOVER");

    // Verify retry timer is cancelled on unload (pagehide) and retries are bounded.
    failEventsWith503 = true;
    await api.resyncAfterDisclosureChange();
    expect(timers.getPendingTimeouts().some((t) => t.ms === 300)).toBe(true);
    timers.triggerWindowEvent("pagehide");
    expect(timers.getPendingTimeouts().some((t) => t.ms === 300)).toBe(false);

    // Bounded backoff: after 5 failed retries (300, 600, 1200, 2400, 4800), no 6th timer is scheduled.
    await api.resyncAfterDisclosureChange();
    for (const expectedDelay of [300, 600, 1200, 2400, 4800]) {
      expect(timers.runMatchingTimeout((ms) => ms === expectedDelay)).toBe(true);
      await new Promise((r) => setTimeout(r, 10));
    }
    expect(timers.getPendingTimeouts().some((t) => t.ms >= 300 && t.ms !== 1200)).toBe(false);
    expect(timers.getPendingTimeouts().filter((t) => t.ms === 1200).length).toBeLessThanOrEqual(1);
  });

  test("polling fallback mode detects subagent collapse via disclosureRevision and strips toolLog/transcript without SSE", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
    });

    // disclosureRevision starts at 0 and advances monotonically on disclosure-affecting changes.
    expect(session.getHostPreviewStatus().disclosureRevision).toBe(0);
    session.expandSubagent("child-poll");
    expect(session.getHostPreviewStatus().disclosureRevision).toBe(1);
    // Repeated no-op expand does not advance revision.
    session.expandSubagent("child-poll");
    expect(session.getHostPreviewStatus().disclosureRevision).toBe(1);

    expect(
      session.ingest({
        id: "sub-poll-1",
        ts: 1_700_000_010_000,
        kind: "subagent_event",
        parentEventId: "parent-poll",
        childId: "child-poll",
        title: "Polling Fallback Worker",
        status: "done",
        summary: "Polling summary remains visible",
        rawTranscript: "SYNTHETIC_POLL_TRANSCRIPT_HIDE",
        rawToolLog: "SYNTHETIC_POLL_TOOLLOG_HIDE",
      }).status,
    ).toBe("emitted");

    // Verify real HTTP sidecar exposes disclosureRevision on both /api/stream/status and /api/stream/events.
    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();
    try {
      let guestId = "";
      let omitEventsRevision = false;

      const { api, getEl, eventSources } = createGuestUiHarness(async (url) => {
        if (url === "/api/info") {
          const res = await fetch(`${localUrl}/api/info`);
          return { ok: res.ok, status: res.status, json: () => res.json() };
        }
        if (url === "/api/knock") {
          const res = await fetch(`${localUrl}/api/knock`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ guestName: "PollViewer" }),
          });
          const body = (await res.json()) as { guestId: string; guestToken: string; state: string };
          guestId = body.guestId;
          return { ok: res.ok, status: res.status, json: async () => body };
        }
        if (url === "/api/stream/status") {
          const status = session.getStatusForGuest(guestId);
          return { ok: true, status: 200, json: async () => status };
        }
        if (url.startsWith("/api/stream/events")) {
          const parsed = new URL(url, "https://guest.example.test");
          const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
          const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
          const events = session.getRecentEventsForGuest(guestId, {
            afterSeq,
            limit,
            direction: "forward",
          });
          const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
          const payload: Record<string, unknown> = {
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          };
          if (!omitEventsRevision) {
            payload.disclosureRevision = session.getDisclosureRevision();
          }
          return { ok: true, status: 200, json: async () => payload };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      });

      await new Promise((r) => setTimeout(r, 30));
      expect(eventSources.length).toBe(1);
      // Simulate SSE being completely unavailable (errored, no SSE disclosure events ever delivered).
      eventSources[0]!.emit("error");

      // Initially expanded subagent toolLog and transcript are visible.
      const beforeCollapse = api.getReceived().find((e) => e.id === "sub-poll-1");
      expect(beforeCollapse).toBeDefined();
      expect(beforeCollapse!.payload.toolLog).toBe("SYNTHETIC_POLL_TOOLLOG_HIDE");
      expect(beforeCollapse!.payload.transcript).toBe("SYNTHETIC_POLL_TRANSCRIPT_HIDE");
      expect(getEl("g-feed").innerHTML).toContain("SYNTHETIC_POLL_TOOLLOG_HIDE");

      // Verify live HTTP endpoints return disclosureRevision: 1 before collapse.
      const httpKnock = await fetch(`${localUrl}/api/knock`, { method: "POST" });
      const { guestToken: httpToken } = (await httpKnock.json()) as { guestToken: string };
      const httpHeaders = { Authorization: `Bearer ${httpToken}` };
      const httpStatusBefore = (await (
        await fetch(`${localUrl}/api/stream/status`, { headers: httpHeaders })
      ).json()) as { disclosureRevision: number };
      const httpEventsBefore = (await (
        await fetch(`${localUrl}/api/stream/events?afterSeq=0&limit=50`, { headers: httpHeaders })
      ).json()) as { disclosureRevision: number };
      expect(httpStatusBefore.disclosureRevision).toBe(1);
      expect(httpEventsBefore.disclosureRevision).toBe(1);

      // Host collapses the subagent: disclosure config and latestSeq are unchanged, but disclosureRevision advances 1 -> 2.
      session.collapseSubagent("child-poll");
      expect(session.getHostPreviewStatus().disclosureRevision).toBe(2);

      const httpStatusAfter = (await (
        await fetch(`${localUrl}/api/stream/status`, { headers: httpHeaders })
      ).json()) as { disclosureRevision: number };
      const httpEventsAfter = (await (
        await fetch(`${localUrl}/api/stream/events?afterSeq=1&limit=50`, { headers: httpHeaders })
      ).json()) as { events: unknown[]; disclosureRevision: number };
      expect(httpStatusAfter.disclosureRevision).toBe(2);
      expect(httpEventsAfter.events).toHaveLength(0);
      expect(httpEventsAfter.disclosureRevision).toBe(2);

      // Part A: Polling fallback via pollIncrementalEvents() detects disclosureRevision 1 -> 2 and reconciles immediately.
      await api.pollIncrementalEvents();
      await new Promise((r) => setTimeout(r, 30));

      const afterPollCollapse = api.getReceived().find((e) => e.id === "sub-poll-1");
      expect(afterPollCollapse).toBeDefined();
      expect(afterPollCollapse!.payload.logsHidden).toBe(true);
      expect("toolLog" in afterPollCollapse!.payload).toBe(false);
      expect("transcript" in afterPollCollapse!.payload).toBe(false);
      expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_POLL_TOOLLOG_HIDE");
      expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_POLL_TRANSCRIPT_HIDE");

      // Part B: Re-expand (rev 3) and reconcile, then collapse again (rev 4) and verify /api/stream/status
      // refreshStatus() -> applyStatusSnapshot() ALSO detects disclosureRevision change even without events payload revision.
      session.expandSubagent("child-poll");
      expect(session.getHostPreviewStatus().disclosureRevision).toBe(3);
      await api.refreshStatus();
      await new Promise((r) => setTimeout(r, 30));
      expect(api.getReceived().find((e) => e.id === "sub-poll-1")?.payload.toolLog).toBe(
        "SYNTHETIC_POLL_TOOLLOG_HIDE",
      );

      omitEventsRevision = true;
      session.collapseSubagent("child-poll");
      expect(session.getHostPreviewStatus().disclosureRevision).toBe(4);
      await api.refreshStatus();
      await new Promise((r) => setTimeout(r, 30));

      const afterStatusCollapse = api.getReceived().find((e) => e.id === "sub-poll-1");
      expect(afterStatusCollapse!.payload.logsHidden).toBe(true);
      expect("toolLog" in afterStatusCollapse!.payload).toBe(false);
      expect("transcript" in afterStatusCollapse!.payload).toBe(false);
      expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_POLL_TOOLLOG_HIDE");
      expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_POLL_TRANSCRIPT_HIDE");
    } finally {
      await sidecar.close();
    }
  });

  test("failed multi-page authoritative resync (page 1 HTTP 200, page 2 HTTP 503) does not advance maxSeenSeq prematurely and retry recovers all events", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
      maxBufferedEvents: 1200,
    });
    session.expandSubagent("child-multipage");

    // Seed initial event (seq 1) with expandable subagent logs.
    expect(
      session.ingest({
        id: "sub-mp-1",
        ts: 1_700_000_001_000,
        kind: "subagent_event",
        parentEventId: "p-mp",
        childId: "child-multipage",
        title: "Multi-page Worker",
        status: "done",
        summary: "Initial summary",
        rawTranscript: "SYNTHETIC_MULTIPAGE_REVOKED_TRANSCRIPT",
        rawToolLog: "SYNTHETIC_MULTIPAGE_REVOKED_TOOLLOG",
      }).status,
    ).toBe("emitted");

    let guestId = "";
    let failPage2With503 = false;
    let eventsFetches = 0;

    const { api, getEl, eventSources, timers } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "MultiPageViewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "synthetic-multipage-token",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        return {
          ok: true,
          status: 200,
          json: async () => session.getStatusForGuest(guestId),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        eventsFetches += 1;
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        if (failPage2With503 && afterSeq >= 500) {
          return {
            ok: false,
            status: 503,
            json: async () => ({ error: "Page 2 temporarily unavailable" }),
          };
        }
        const events = session.getRecentEventsForGuest(guestId, {
          afterSeq,
          limit,
          direction: "forward",
        });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 25));
    expect(eventSources.length).toBe(1);
    const es = eventSources[0]!;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    expect(api.getMaxSeq()).toBe(1);
    expect(api.getReceived().find((e) => e.id === "sub-mp-1")?.payload.toolLog).toBe(
      "SYNTHETIC_MULTIPAGE_REVOKED_TOOLLOG",
    );

    // Add 600 more events (seq 2..601) so authoritative resync spans 2 pages (1..500, 501..601).
    for (let i = 2; i <= 601; i += 1) {
      expect(
        session.ingest({
          id: `mp-ev-${i}`,
          ts: 1_700_000_000_000 + i * 1000,
          kind: "tool_call",
          toolName: "Read",
          summary: `Multi-page step ${i}`,
        }).status,
      ).toBe("emitted");
    }

    // Collapse subagent and force page 2 (afterSeq >= 500) to fail with HTTP 503 while page 1 returns HTTP 200.
    session.collapseSubagent("child-multipage");
    failPage2With503 = true;
    const fetchesBefore = eventsFetches;

    es.emit("disclosure", {
      level: "activity_plus_chat",
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });
    await new Promise((r) => setTimeout(r, 30));

    // Page 1 succeeded (200) and page 2 failed (503).
    expect(eventsFetches - fetchesBefore).toBeGreaterThanOrEqual(2);
    // Critical invariant: global maxSeenSeq MUST NOT have been advanced to 500 by the aborted page 1!
    expect(api.getMaxSeq()).toBe(1);
    // Fail-closed invalidation keeps cached state cleared until authoritative resync completes.
    expect(api.getReceived()).toHaveLength(0);
    expect(getEl("g-feed").innerHTML).toContain("Refreshing view…");
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_MULTIPAGE_REVOKED_TOOLLOG");
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_MULTIPAGE_REVOKED_TRANSCRIPT");
    expect(timers.getPendingTimeouts().some((t) => t.ms === 300)).toBe(true);

    // Server recovers -> trigger retry timer and verify ALL 601 events are recovered with zero skipped events!
    failPage2With503 = false;
    expect(timers.runMatchingTimeout((ms) => ms === 300)).toBe(true);
    await new Promise((r) => setTimeout(r, 30));

    expect(api.getMaxSeq()).toBe(601);
    expect(api.getReceived()).toHaveLength(601);
    expect(api.getReceived().map((e) => e.seq)).toEqual(
      Array.from({ length: 601 }, (_, idx) => idx + 1),
    );
    const recoveredSub = api.getReceived().find((e) => e.id === "sub-mp-1");
    expect(recoveredSub!.payload.logsHidden).toBe(true);
    expect("toolLog" in recoveredSub!.payload).toBe(false);
    expect("transcript" in recoveredSub!.payload).toBe(false);
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_MULTIPAGE_REVOKED_TOOLLOG");
  });
});

describe("Retroactive PII redaction when enabling redactPii: true", () => {
  test("setDisclosure({ redactPii: true }) scrubs retained events, derived status, subagents, diffs, search, and /context.md for new guests and notifies listeners", async () => {
    const dummyEmail = "alice.demo@example.test";
    const session = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: `sess-${dummyEmail}` },
      title: `Session for ${dummyEmail}`,
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: {
        level: "activity_plus_chat",
        includeSubagentLogs: true,
        includeRawStdout: true,
        includeRawFileContent: true,
        attachmentPolicy: "auto_share",
        redactPii: false,
      },
    });

    // Ingest events containing synthetic PII while redactPii is false.
    expect(
      session.ingest({
        id: "pii-goal",
        ts: 1_700_000_001_000,
        kind: "goal_update",
        goal: `Help ${dummyEmail} debug build`,
      }).status,
    ).toBe("emitted");
    expect(
      session.ingest({
        id: "pii-msg",
        ts: 1_700_000_002_000,
        kind: "message",
        role: "user",
        speaker: { name: `User ${dummyEmail}`, kind: "human", id: dummyEmail },
        text: `Please reply to ${dummyEmail} with updates`,
        attachments: [makeAttachment(`report-${dummyEmail}.txt`, "synthetic attachment body")],
      }).status,
    ).toBe("emitted");
    expect(
      session.ingest({
        id: "pii-tool",
        ts: 1_700_000_003_000,
        kind: "tool_call",
        toolName: "Bash",
        summary: `Checked contact ${dummyEmail}`,
        filePath: `notes/${dummyEmail}.md`,
        command: `echo ${dummyEmail}`,
        diffSummary: `Updated ${dummyEmail}`,
        rawStdout: `stdout: ${dummyEmail}`,
      }).status,
    ).toBe("emitted");
    expect(
      session.ingest({
        id: "pii-fc",
        ts: 1_700_000_004_000,
        kind: "file_change",
        filePath: `contacts/${dummyEmail}.txt`,
        changeType: "modify",
        diffSummary: `Changed ${dummyEmail}`,
        rawFileContent: `owner=${dummyEmail}`,
      }).status,
    ).toBe("emitted");
    expect(
      session.ingest({
        id: "pii-sub",
        ts: 1_700_000_005_000,
        kind: "subagent_event",
        parentEventId: "pii-tool",
        childId: "child-pii",
        title: `Helper for ${dummyEmail}`,
        status: "done",
        touchedFiles: [`sub/${dummyEmail}.log`],
        summary: `Emailed ${dummyEmail}`,
        rawTranscript: `Transcript mentioning ${dummyEmail}`,
        rawToolLog: `ToolLog mentioning ${dummyEmail}`,
      }).status,
    ).toBe("emitted");

    // Sanity check: before toggling redactPii, dummyEmail is present.
    expect(session.getHostPreviewStatus().currentGoal).toContain(dummyEmail);
    expect(session.renderMarkdownContext()).toContain(dummyEmail);

    const revBefore = session.getDisclosureRevision();
    const disclosureNotifs: string[] = [];
    session.subscribeDisclosure((level) => disclosureNotifs.push(level));

    // Toggle redactPii -> true!
    session.setDisclosure({ redactPii: true });
    expect(session.getDisclosureRevision()).toBe(revBefore + 1);
    expect(disclosureNotifs).toHaveLength(1);

    // Admit a brand-new guest over HTTP and verify dummyEmail does NOT appear anywhere.
    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();
    try {
      const knockRes = await fetch(`${localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "NewGuestAfterRedactPii" }),
      });
      const { guestToken } = (await knockRes.json()) as { guestToken: string };
      const guestHeaders = { Authorization: `Bearer ${guestToken}` };

      const statusRes = await fetch(`${localUrl}/api/stream/status`, { headers: guestHeaders });
      expect(statusRes.status).toBe(200);
      const statusText = await statusRes.text();
      expect(statusText).not.toContain(dummyEmail);
      expect(statusText).toContain("[REDACTED:EMAIL]");

      const eventsRes = await fetch(`${localUrl}/api/stream/events?afterSeq=0&limit=50`, {
        headers: guestHeaders,
      });
      expect(eventsRes.status).toBe(200);
      const eventsText = await eventsRes.text();
      expect(eventsText).not.toContain(dummyEmail);
      expect(eventsText).toContain("[REDACTED:EMAIL]");

      const diffRes = await fetch(`${localUrl}/api/stream/diff`, { headers: guestHeaders });
      expect(diffRes.status).toBe(200);
      expect(await diffRes.text()).not.toContain(dummyEmail);

      const searchRes = await fetch(
        `${localUrl}/api/stream/search?q=${encodeURIComponent(dummyEmail)}`,
        { headers: guestHeaders },
      );
      expect(searchRes.status).toBe(200);
      const searchBody = (await searchRes.json()) as { events: unknown[] };
      expect(searchBody.events).toHaveLength(0);

      const contextRes = await fetch(`${localUrl}/context.md`, { headers: guestHeaders });
      expect(contextRes.status).toBe(200);
      const contextText = await contextRes.text();
      expect(contextText).not.toContain(dummyEmail);
      expect(contextText).toContain("[REDACTED:EMAIL]");
    } finally {
      await sidecar.close();
    }
  });
});

describe("Timestamp bounds validation for JS Date range", () => {
  test("ingest-batch and ingest reject out-of-range timestamps (e.g. 1e20) atomically with HTTP 400 and keep /context.md healthy", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
    });
    expect(
      session.ingest({
        id: "baseline-ts-goal",
        ts: 1_700_000_000_000,
        kind: "goal_update",
        goal: "Healthy baseline goal",
      }).status,
    ).toBe("emitted");

    // Direct session.ingest also drops out-of-range timestamps defensively.
    expect(
      session.ingest({
        id: "direct-bad-ts",
        ts: 1e20,
        kind: "goal_update",
        goal: "Should be dropped",
      }),
    ).toEqual({ status: "dropped", reason: "invalid_timestamp" });

    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();
    try {
      const hostHeaders = {
        Authorization: `Bearer ${sidecar.hostToken}`,
        "Content-Type": "application/json",
      };

      for (const badTs of [1e20, -1e20, 8_640_000_000_000_001, -8_640_000_000_000_001]) {
        const batchPayload = {
          events: [
            {
              id: `valid-alongside-${badTs}`,
              ts: 1_700_000_001_000,
              kind: "goal_update",
              goal: "Valid sibling must not be applied",
            },
            {
              id: `invalid-ts-${badTs}`,
              ts: badTs,
              kind: "goal_update",
              goal: "Out of range Date timestamp",
            },
          ],
        };

        for (const endpoint of ["/api/host/ingest-batch", "/api/host/ingest"]) {
          const res = await fetch(`${localUrl}${endpoint}`, {
            method: "POST",
            headers: hostHeaders,
            body: JSON.stringify(batchPayload),
          });
          expect(res.status).toBe(400);
        }

        const singleRes = await fetch(`${localUrl}/api/host/ingest`, {
          method: "POST",
          headers: hostHeaders,
          body: JSON.stringify(batchPayload.events[1]),
        });
        expect(singleRes.status).toBe(400);
      }

      // Neither the valid sibling nor the out-of-range event was applied.
      expect(session.getHostPreviewEvents().map((e) => e.id)).toEqual(["baseline-ts-goal"]);
      expect(session.getHostPreviewStatus().currentGoal).toBe("Healthy baseline goal");

      // /context.md stays healthy and renders HTTP 200 cleanly.
      const contextRes = await fetch(`${localUrl}/context.md`);
      expect(contextRes.status).toBe(200);
      const md = await contextRes.text();
      expect(md).toContain("Healthy baseline goal");

      // Boundary valid JS Date timestamps (+/-8.64e15) are accepted and render safely on /context.md.
      const boundaryRes = await fetch(`${localUrl}/api/host/ingest-batch`, {
        method: "POST",
        headers: hostHeaders,
        body: JSON.stringify({
          events: [
            { id: "ts-max", ts: 8_640_000_000_000_000, kind: "goal_update", goal: "Max Date boundary" },
            { id: "ts-min", ts: -8_640_000_000_000_000, kind: "message", role: "assistant", text: "Min Date boundary" },
          ],
        }),
      });
      expect(boundaryRes.status).toBe(200);
      const contextAfterBoundary = await fetch(`${localUrl}/context.md`);
      expect(contextAfterBoundary.status).toBe(200);
      const mdAfter = await contextAfterBoundary.text();
      expect(mdAfter).toContain("Max Date boundary");
      expect(mdAfter).toContain("Min Date boundary");
    } finally {
      await sidecar.close();
    }
  });
});

describe("Astra re-review hardening: PII fail-closed resync, identifier redaction, SSE opening revision, poll cursor, and outage recovery", () => {
  test("Finding 1: cached PII across chat, goal, file chip, title, and subagent clears immediately on 503 resync and restores redacted snapshot on 200", async () => {
    const dummyEmail = "pii.failclosed@example.test";
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      title: `Debug for ${dummyEmail}`,
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });

    expect(
      session.ingest({
        id: "pii-fc-goal",
        ts: 1_700_000_001_000,
        kind: "goal_update",
        goal: `Investigate login for ${dummyEmail}`,
      }).status,
    ).toBe("emitted");
    expect(
      session.ingest({
        id: "pii-fc-chat",
        ts: 1_700_000_002_000,
        kind: "message",
        role: "user",
        speaker: { name: `Owner ${dummyEmail}`, kind: "human", id: dummyEmail },
        text: `Contact ${dummyEmail} once build is green`,
      }).status,
    ).toBe("emitted");
    expect(
      session.ingest({
        id: "pii-fc-file",
        ts: 1_700_000_003_000,
        kind: "file_change",
        filePath: `reports/${dummyEmail}.md`,
        changeType: "modify",
        diffSummary: `Updated ${dummyEmail} report`,
      }).status,
    ).toBe("emitted");
    expect(
      session.ingest({
        id: "pii-fc-sub",
        ts: 1_700_000_004_000,
        kind: "subagent_event",
        parentEventId: "pii-fc-file",
        childId: `worker-${dummyEmail}`,
        title: `Audit for ${dummyEmail}`,
        status: "done",
        summary: `Checked ${dummyEmail}`,
      }).status,
    ).toBe("emitted");

    let guestId = "";
    let outage503 = false;

    const { api, getEl, eventSources, timers } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "PiiResyncViewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "synthetic-pii-token",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        if (outage503) {
          return { ok: false, status: 503, json: async () => ({ error: "status 503" }) };
        }
        return {
          ok: true,
          status: 200,
          json: async () => session.getStatusForGuest(guestId),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        if (outage503) {
          return { ok: false, status: 503, json: async () => ({ error: "events 503" }) };
        }
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        const events = session.getRecentEventsForGuest(guestId, {
          afterSeq,
          limit,
          direction: "forward",
        });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 25));
    expect(eventSources.length).toBe(1);
    const es = eventSources[0]!;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 0,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    // Sanity check: unredacted dummy email is visible across feed, goal, file chips, and title before redactPii is enabled.
    expect(JSON.stringify(api.getReceived())).toContain(dummyEmail);
    expect(getEl("g-feed").innerHTML).toContain(dummyEmail);
    expect(getEl("g-goal").innerHTML).toContain(dummyEmail);
    expect(getEl("g-files").innerHTML).toContain(dummyEmail);
    expect(getEl("g-session-eyebrow").textContent).toContain(dummyEmail);

    // Select the file chip containing the dummy email and open the files drawer so #g-files-toggle holds its basename.
    getEl("g-files-toggle").dispatchEvent("click");
    api.toggleFileFilter(`reports/${dummyEmail}.md`);
    expect(getEl("g-files-toggle").textContent).toContain(dummyEmail);
    expect(getEl("g-files-toggle").getAttribute("aria-expanded")).toBe("true");
    expect(getEl("g-files-toggle").classList.contains("has-filter")).toBe(true);
    expect(api.getSelectedFileFilter()).toBe(`reports/${dummyEmail}.md`);

    // Host enables redactPii: true while BOTH /api/stream/status and /api/stream/events return HTTP 503.
    session.setDisclosure({ redactPii: true });
    outage503 = true;

    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: session.getDisclosureRevision(),
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    // IMMEDIATELY (before even awaiting network failure), dummy email is completely absent from cached state and DOM!
    expect(api.getReceived()).toHaveLength(0);
    expect(getEl("g-feed").innerHTML).toContain("Refreshing view…");
    expect(getEl("g-feed").innerHTML).not.toContain(dummyEmail);
    expect(getEl("g-goal").innerHTML).not.toContain(dummyEmail);
    expect(getEl("g-goal").textContent).not.toContain(dummyEmail);
    expect(getEl("g-files").innerHTML).not.toContain(dummyEmail);
    expect(getEl("g-files-toggle").textContent).toBe("0 files ▸");
    expect(getEl("g-files-toggle").textContent).not.toContain(dummyEmail);
    expect(getEl("g-files-toggle").getAttribute("aria-expanded")).toBe("false");
    expect(getEl("g-files-toggle").classList.contains("has-filter")).toBe(false);
    expect(getEl("g-files-toggle").classList.contains("hidden")).toBe(true);
    expect(api.getSelectedFileFilter()).toBeNull();
    expect(getEl("g-session-eyebrow").textContent).not.toContain(dummyEmail);
    expect(getEl("g-session-eyebrow").title).not.toContain(dummyEmail);

    await new Promise((r) => setTimeout(r, 25));

    // After HTTP 503 failures, dummy email remains absent everywhere and retry timer is scheduled.
    expect(api.getReceived()).toHaveLength(0);
    expect(getEl("g-feed").innerHTML).not.toContain(dummyEmail);
    expect(getEl("g-goal").innerHTML).not.toContain(dummyEmail);
    expect(getEl("g-files").innerHTML).not.toContain(dummyEmail);
    expect(getEl("g-files-toggle").textContent).toBe("0 files ▸");
    expect(getEl("g-files-toggle").textContent).not.toContain(dummyEmail);
    expect(getEl("g-session-eyebrow").textContent).not.toContain(dummyEmail);
    expect(timers.getPendingTimeouts().some((t) => t.ms === 300)).toBe(true);

    // Server recovers (HTTP 200) -> retry restores the redacted snapshot cleanly!
    outage503 = false;
    expect(timers.runMatchingTimeout((ms) => ms === 300)).toBe(true);
    await new Promise((r) => setTimeout(r, 25));

    expect(api.getReceived().length).toBe(4);
    expect(JSON.stringify(api.getReceived())).not.toContain(dummyEmail);
    expect(JSON.stringify(api.getReceived())).toContain("[REDACTED:EMAIL]");
    expect(getEl("g-feed").innerHTML).not.toContain(dummyEmail);
    expect(getEl("g-feed").innerHTML).toContain("REDACTED:EMAIL");
    expect(getEl("g-goal").innerHTML).not.toContain(dummyEmail);
    expect(getEl("g-goal").innerHTML).toContain("REDACTED:EMAIL");
    expect(getEl("g-files").innerHTML).not.toContain(dummyEmail);
    expect(getEl("g-files").innerHTML).toContain("REDACTED:EMAIL");
    expect(getEl("g-files-toggle").textContent).not.toContain(dummyEmail);
    expect(getEl("g-session-eyebrow").textContent).not.toContain(dummyEmail);
    expect(getEl("g-session-eyebrow").textContent).toContain("[REDACTED:EMAIL]");
  });

  test("Finding 2: guest-visible identifiers (childId, parentChildId, speaker.id, toolName) redact PII on both fresh projection and retroactive redactPii toggle while preserving tree and expand/collapse", async () => {
    const parentEmail = "parent.id@example.test";
    const childEmail = "child.id@example.test";
    const speakerEmail = "speaker.id@example.test";
    const toolEmail = "tool.id@example.test";
    const allEmails = [parentEmail, childEmail, speakerEmail, toolEmail];

    // Part A: Fresh projection with redactPii: true
    const freshSession = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: false, redactPii: true },
    });
    freshSession.expandSubagent(`child-${childEmail}`);

    expect(
      freshSession.ingest({
        id: "f-msg",
        ts: 1_700_000_001_000,
        kind: "message",
        role: "user",
        speaker: { name: "Speaker", kind: "human", id: `usr-${speakerEmail}` },
        text: "Hello",
      }).status,
    ).toBe("emitted");
    expect(
      freshSession.ingest({
        id: "f-tool",
        ts: 1_700_000_002_000,
        kind: "tool_call",
        toolName: `mcp_${toolEmail}`,
        summary: "Ran tool",
      }).status,
    ).toBe("emitted");
    expect(
      freshSession.ingest({
        id: "f-sub-parent",
        ts: 1_700_000_003_000,
        kind: "subagent_event",
        parentEventId: "f-tool",
        childId: `parent-${parentEmail}`,
        title: "Parent Worker",
        status: "running",
      }).status,
    ).toBe("emitted");
    expect(
      freshSession.ingest({
        id: "f-sub-child",
        ts: 1_700_000_004_000,
        kind: "subagent_event",
        parentEventId: "f-sub-parent",
        parentChildId: `parent-${parentEmail}`,
        childId: `child-${childEmail}`,
        title: "Child Worker",
        status: "done",
        rawToolLog: "SYNTHETIC_FRESH_CHILD_LOG",
      }).status,
    ).toBe("emitted");

    const freshSidecar = new PeekfeedSidecarServer({ session: freshSession, port: 0 });
    const { localUrl: freshUrl } = await freshSidecar.start();
    try {
      const knockRes = await fetch(`${freshUrl}/api/knock`, { method: "POST" });
      const { guestToken } = (await knockRes.json()) as { guestToken: string };
      const headers = { Authorization: `Bearer ${guestToken}` };

      const statusText = await (await fetch(`${freshUrl}/api/stream/status`, { headers })).text();
      const eventsText = await (
        await fetch(`${freshUrl}/api/stream/events?afterSeq=0&limit=50`, { headers })
      ).text();
      const contextText = await (await fetch(`${freshUrl}/context.md`, { headers })).text();

      for (const email of allEmails) {
        expect(statusText).not.toContain(email);
        expect(eventsText).not.toContain(email);
        expect(contextText).not.toContain(email);
      }
      expect(statusText).toContain("[REDACTED:EMAIL]");
      expect(eventsText).toContain("[REDACTED:EMAIL]");
      expect(contextText).toContain("[REDACTED:EMAIL]");

      // Nested parent-child tree linkage stays intact under deterministic redacted IDs!
      const freshStatus = JSON.parse(statusText) as {
        subagents: Array<{ childId: string; children: Array<{ childId: string; parentChildId?: string }> }>;
      };
      expect(freshStatus.subagents).toHaveLength(1);
      expect(freshStatus.subagents[0]!.children).toHaveLength(1);
      expect(freshStatus.subagents[0]!.children[0]!.parentChildId).toBe(
        freshStatus.subagents[0]!.childId,
      );

      // Expanded subagent honored expandSubagent(rawChildId) AND collapses via rawChildId!
      const freshEvents = JSON.parse(eventsText) as {
        events: Array<{ id: string; payload: Record<string, unknown> }>;
      };
      const childEvBefore = freshEvents.events.find((e) => e.id === "f-sub-child")!;
      expect(childEvBefore.payload.logsHidden).toBe(false);
      expect(childEvBefore.payload.toolLog).toBe("SYNTHETIC_FRESH_CHILD_LOG");

      freshSession.collapseSubagent(`child-${childEmail}`);
      const eventsAfterCollapse = (await (
        await fetch(`${freshUrl}/api/stream/events?afterSeq=0&limit=50`, { headers })
      ).json()) as { events: Array<{ id: string; payload: Record<string, unknown> }> };
      const childEvAfter = eventsAfterCollapse.events.find((e) => e.id === "f-sub-child")!;
      expect(childEvAfter.payload.logsHidden).toBe(true);
      expect("toolLog" in childEvAfter.payload).toBe(false);
    } finally {
      await freshSidecar.close();
    }

    // Part B: Retroactive setDisclosure({ redactPii: true }) after ingesting with redactPii: false
    const retroSession = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: false, redactPii: false },
    });
    retroSession.expandSubagent(`child-${childEmail}`);

    expect(
      retroSession.ingest({
        id: "r-msg",
        ts: 1_700_000_001_000,
        kind: "message",
        role: "user",
        speaker: { name: "Speaker", kind: "human", id: `usr-${speakerEmail}` },
        text: "Hello",
      }).status,
    ).toBe("emitted");
    expect(
      retroSession.ingest({
        id: "r-tool",
        ts: 1_700_000_002_000,
        kind: "tool_call",
        toolName: `mcp_${toolEmail}`,
        summary: "Ran tool",
      }).status,
    ).toBe("emitted");
    expect(
      retroSession.ingest({
        id: "r-sub-parent",
        ts: 1_700_000_003_000,
        kind: "subagent_event",
        parentEventId: "r-tool",
        childId: `parent-${parentEmail}`,
        title: "Parent Worker",
        status: "running",
      }).status,
    ).toBe("emitted");
    expect(
      retroSession.ingest({
        id: "r-sub-child",
        ts: 1_700_000_004_000,
        kind: "subagent_event",
        parentEventId: "r-sub-parent",
        parentChildId: `parent-${parentEmail}`,
        childId: `child-${childEmail}`,
        title: "Child Worker",
        status: "done",
        rawToolLog: "SYNTHETIC_RETRO_CHILD_LOG",
      }).status,
    ).toBe("emitted");

    // Toggle redactPii: true retroactively!
    retroSession.setDisclosure({ redactPii: true });

    const retroSidecar = new PeekfeedSidecarServer({ session: retroSession, port: 0 });
    const { localUrl: retroUrl } = await retroSidecar.start();
    try {
      const knockRes = await fetch(`${retroUrl}/api/knock`, { method: "POST" });
      const { guestToken } = (await knockRes.json()) as { guestToken: string };
      const headers = { Authorization: `Bearer ${guestToken}` };

      const statusText = await (await fetch(`${retroUrl}/api/stream/status`, { headers })).text();
      const eventsText = await (
        await fetch(`${retroUrl}/api/stream/events?afterSeq=0&limit=50`, { headers })
      ).text();
      const contextText = await (await fetch(`${retroUrl}/context.md`, { headers })).text();

      for (const email of allEmails) {
        expect(statusText).not.toContain(email);
        expect(eventsText).not.toContain(email);
        expect(contextText).not.toContain(email);
      }

      // Parent-child tree linkage stays intact after rescrub!
      const retroStatus = JSON.parse(statusText) as {
        subagents: Array<{ childId: string; children: Array<{ childId: string; parentChildId?: string }> }>;
      };
      expect(retroStatus.subagents).toHaveLength(1);
      expect(retroStatus.subagents[0]!.children).toHaveLength(1);
      const redactedChildId = retroStatus.subagents[0]!.children[0]!.childId;
      expect(retroStatus.subagents[0]!.children[0]!.parentChildId).toBe(
        retroStatus.subagents[0]!.childId,
      );

      // Expanded subagent stays expanded across rescrub, and host can collapse using EITHER raw ID or redacted ID!
      const eventsBefore = JSON.parse(eventsText) as {
        events: Array<{ id: string; payload: Record<string, unknown> }>;
      };
      expect(eventsBefore.events.find((e) => e.id === "r-sub-child")!.payload.toolLog).toBe(
        "SYNTHETIC_RETRO_CHILD_LOG",
      );

      // Collapse using raw ID -> works!
      retroSession.collapseSubagent(`child-${childEmail}`);
      const eventsCollapsed = (await (
        await fetch(`${retroUrl}/api/stream/events?afterSeq=0&limit=50`, { headers })
      ).json()) as { events: Array<{ id: string; payload: Record<string, unknown> }> };
      expect(eventsCollapsed.events.find((e) => e.id === "r-sub-child")!.payload.logsHidden).toBe(true);
      expect("toolLog" in eventsCollapsed.events.find((e) => e.id === "r-sub-child")!.payload).toBe(false);

      // Re-expand using redacted ID (as host UI would pass from status.subagents) -> works!
      retroSession.expandSubagent(redactedChildId);
      const eventsReexpanded = (await (
        await fetch(`${retroUrl}/api/stream/events?afterSeq=0&limit=50`, { headers })
      ).json()) as { events: Array<{ id: string; payload: Record<string, unknown> }> };
      expect(eventsReexpanded.events.find((e) => e.id === "r-sub-child")!.payload.logsHidden).toBe(false);
    } finally {
      await retroSidecar.close();
    }
  });

  test("Finding 3: opening SSE disclosure frame includes disclosureRevision and reconciles a same-level revocation that happened between HTTP backlog and SSE connect", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
    });
    session.expandSubagent("child-sse-race");
    expect(
      session.ingest({
        id: "sub-sse-race",
        ts: 1_700_000_001_000,
        kind: "subagent_event",
        parentEventId: "p-race",
        childId: "child-sse-race",
        title: "Opening SSE Race Worker",
        status: "done",
        summary: "Summary",
        rawTranscript: "SYNTHETIC_OPENING_SSE_TRANSCRIPT",
        rawToolLog: "SYNTHETIC_OPENING_SSE_TOOLLOG",
      }).status,
    ).toBe("emitted");

    // Part A: Verify real HTTP SSE server includes disclosureRevision on opening AND subsequent disclosure frames.
    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();
    const abort = new AbortController();
    try {
      const knockRes = await fetch(`${localUrl}/api/knock`, { method: "POST" });
      const { guestToken } = (await knockRes.json()) as { guestToken: string };
      const sseRes = await fetch(`${localUrl}/api/stream/sse?afterSeq=99`, {
        headers: { Authorization: `Bearer ${guestToken}` },
        signal: abort.signal,
      });
      const reader = sseRes.body!.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      const readNextDisclosure = async () => {
        while (true) {
          while (!buf.includes("\n\n")) {
            const { value, done } = await reader.read();
            if (done) throw new Error("SSE ended early");
            buf += decoder.decode(value, { stream: true });
          }
          const idx = buf.indexOf("\n\n");
          const frame = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          if (frame.startsWith("event: disclosure\ndata: ")) {
            return JSON.parse(frame.slice("event: disclosure\ndata: ".length)) as {
              level: string;
              disclosureRevision: number;
              allowedGuestViews: string[];
            };
          }
        }
      };

      const openingFrame = await readNextDisclosure();
      expect(openingFrame.level).toBe("activity_plus_chat");
      expect(openingFrame.disclosureRevision).toBe(1);

      session.collapseSubagent("child-sse-race");
      const updateFrame = await readNextDisclosure();
      expect(updateFrame.level).toBe("activity_plus_chat");
      expect(updateFrame.disclosureRevision).toBe(2);
    } finally {
      abort.abort();
      await sidecar.close();
    }

    // Re-expand for Part B (revision becomes 3).
    session.expandSubagent("child-sse-race");
    expect(session.getDisclosureRevision()).toBe(3);

    // Part B: Runtime UI race — HTTP backlog captures expanded subagent at rev 3, host collapses to rev 4
    // BEFORE the opening SSE disclosure frame arrives with same level ("activity_plus_chat") and rev 4!
    let guestId = "";
    const { api, getEl, eventSources } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "SseRaceViewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "synthetic-sse-race-token",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        return {
          ok: true,
          status: 200,
          json: async () => session.getStatusForGuest(guestId),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        const events = session.getRecentEventsForGuest(guestId, {
          afterSeq,
          limit,
          direction: "forward",
        });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 25));
    expect(eventSources.length).toBe(1);
    const es = eventSources[0]!;

    // HTTP backlog already captured expanded subagent at rev 3 BEFORE opening SSE frame arrives.
    expect(api.getReceived().find((e) => e.id === "sub-sse-race")?.payload.toolLog).toBe(
      "SYNTHETIC_OPENING_SSE_TOOLLOG",
    );
    expect(getEl("g-feed").innerHTML).toContain("SYNTHETIC_OPENING_SSE_TOOLLOG");

    // Host collapses subagent (rev 3 -> 4) BEFORE opening SSE frame is delivered!
    session.collapseSubagent("child-sse-race");
    expect(session.getDisclosureRevision()).toBe(4);

    // FIRST (opening!) SSE disclosure frame arrives with same level but disclosureRevision: 4!
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 4,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    // Immediate fail-closed invalidation removes stale logs synchronously.
    expect(api.getReceived()).toHaveLength(0);
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_OPENING_SSE_TOOLLOG");
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_OPENING_SSE_TRANSCRIPT");

    // Wait for authoritative resync to complete.
    await new Promise((r) => setTimeout(r, 30));

    const reconciled = api.getReceived().find((e) => e.id === "sub-sse-race");
    expect(reconciled).toBeDefined();
    expect(reconciled!.payload.logsHidden).toBe(true);
    expect("toolLog" in reconciled!.payload).toBe(false);
    expect("transcript" in reconciled!.payload).toBe(false);
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_OPENING_SSE_TOOLLOG");
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_OPENING_SSE_TRANSCRIPT");
  });

  test("Finding 4: pollIncrementalEvents checks disclosureRevision before advancing maxSeenSeq so widening chat_only -> activity_plus_chat never skips activity events", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "chat_only" },
    });

    expect(
      session.ingest({
        id: "chat-1",
        ts: 1_700_000_001_000,
        kind: "message",
        role: "assistant",
        text: "Initial chat under chat_only",
      }).status,
    ).toBe("emitted");

    let guestId = "";
    let failResyncWith503 = false;

    const { api, getEl, eventSources, timers } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "CursorViewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "synthetic-cursor-token",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        if (failResyncWith503) {
          return { ok: false, status: 503, json: async () => ({ error: "resync status 503" }) };
        }
        return {
          ok: true,
          status: 200,
          json: async () => session.getStatusForGuest(guestId),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        // Let the incremental poll (afterSeq=1) succeed with the widened activity event,
        // while the triggered authoritative resync (afterSeq=0) initially fails with 503!
        if (failResyncWith503 && afterSeq === 0) {
          return { ok: false, status: 503, json: async () => ({ error: "resync backlog 503" }) };
        }
        const events = session.getRecentEventsForGuest(guestId, {
          afterSeq,
          limit,
          direction: "forward",
        });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        const level = session.getStream().disclosure.level;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews:
              level === "chat_only" ? ["chat_only"] : ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 25));
    expect(eventSources.length).toBe(1);
    eventSources[0]!.emit("error"); // Force fallback polling

    expect(api.getMaxSeq()).toBe(1);
    expect(api.getReceived().map((e) => e.id)).toEqual(["chat-1"]);

    // Host widens chat_only -> activity_plus_chat (rev 0 -> 1) and emits activity event at seq 2!
    session.setDisclosure({ level: "activity_plus_chat" });
    expect(
      session.ingest({
        id: "act-2",
        ts: 1_700_000_002_000,
        kind: "tool_call",
        toolName: "Read",
        summary: "SYNTHETIC_WIDENED_ACTIVITY_EVENT",
      }).status,
    ).toBe("emitted");

    // Incremental poll sees act-2 + disclosureRevision 1, while ensuing resync fails with HTTP 503.
    failResyncWith503 = true;
    await api.pollIncrementalEvents();
    await new Promise((r) => setTimeout(r, 25));

    // Critical invariant: maxSeenSeq MUST NOT have been advanced past seq 1 by the stale-disclosure poll!
    expect(api.getMaxSeq()).toBe(1);
    expect(timers.getPendingTimeouts().some((t) => t.ms === 300)).toBe(true);

    // Server recovers (HTTP 200) -> retry delivers both chat-1 and widened activity event act-2 cleanly!
    failResyncWith503 = false;
    expect(timers.runMatchingTimeout((ms) => ms === 300)).toBe(true);
    await new Promise((r) => setTimeout(r, 30));

    expect(api.getMaxSeq()).toBe(2);
    expect(api.getReceived().map((e) => e.id)).toEqual(["chat-1", "act-2"]);
    expect(api.getReceived().find((e) => e.id === "act-2")?.payload.summary).toBe(
      "SYNTHETIC_WIDENED_ACTIVITY_EVENT",
    );
  });

  test("Finding 5: exhausting all 5 resync retries during a transient outage recovers automatically when a later status refresh or poll succeeds at the same disclosureRevision", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
    });
    session.expandSubagent("child-outage");
    expect(
      session.ingest({
        id: "sub-outage",
        ts: 1_700_000_001_000,
        kind: "subagent_event",
        parentEventId: "p-outage",
        childId: "child-outage",
        title: "Outage Worker",
        status: "done",
        summary: "SYNTHETIC_OUTAGE_AUTHORIZED_SUMMARY",
        rawToolLog: "SYNTHETIC_OUTAGE_REVOKED_LOG",
      }).status,
    ).toBe("emitted");

    let guestId = "";
    let failBacklog503 = false;

    const { api, getEl, eventSources, timers } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "OutageViewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "synthetic-outage-token",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        return {
          ok: true,
          status: 200,
          json: async () => session.getStatusForGuest(guestId),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        if (failBacklog503) {
          return { ok: false, status: 503, json: async () => ({ error: "outage 503" }) };
        }
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        const events = session.getRecentEventsForGuest(guestId, {
          afterSeq,
          limit,
          direction: "forward",
        });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 25));
    expect(eventSources.length).toBe(1);
    const es = eventSources[0]!;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 1,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });
    expect(api.getReceived().find((e) => e.id === "sub-outage")?.payload.toolLog).toBe(
      "SYNTHETIC_OUTAGE_REVOKED_LOG",
    );

    // Part A: Collapse subagent (rev 1 -> 2), simulate prolonged 503 outage exhausting ALL 5 burst retries.
    session.collapseSubagent("child-outage");
    expect(session.getDisclosureRevision()).toBe(2);
    failBacklog503 = true;

    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 2,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });
    await new Promise((r) => setTimeout(r, 20));

    for (const delay of [300, 600, 1200, 2400, 4800]) {
      expect(timers.runMatchingTimeout((ms) => ms === delay)).toBe(true);
      await new Promise((r) => setTimeout(r, 15));
    }
    // Burst budget exhausted: no more retry timers scheduled, viewer stays fail-closed.
    expect(timers.getPendingTimeouts().some((t) => t.ms >= 300 && t.ms !== 1200)).toBe(false);
    expect(timers.getPendingTimeouts().filter((t) => t.ms === 1200).length).toBeLessThanOrEqual(1);
    expect(api.getReceived()).toHaveLength(0);
    expect(getEl("g-feed").innerHTML).toContain("Refreshing view…");

    // Outage ends! Backlog now returns 200, disclosureRevision is STILL 2 (unchanged).
    // A subsequent refreshStatus() MUST detect reconciledDisclosureRevision (1) < observedDisclosureRevision (2) and recover!
    failBacklog503 = false;
    await api.refreshStatus();
    await new Promise((r) => setTimeout(r, 30));

    const recoveredAfterStatus = api.getReceived().find((e) => e.id === "sub-outage");
    expect(recoveredAfterStatus).toBeDefined();
    expect(recoveredAfterStatus!.payload.logsHidden).toBe(true);
    expect("toolLog" in recoveredAfterStatus!.payload).toBe(false);
    expect(getEl("g-feed").innerHTML).toContain("SYNTHETIC_OUTAGE_AUTHORIZED_SUMMARY");
    expect(getEl("g-feed").innerHTML).not.toContain("SYNTHETIC_OUTAGE_REVOKED_LOG");

    // Part B: Trigger another revision bump (rev 2 -> 3), exhaust all 5 retries again, then recover via pollIncrementalEvents()!
    session.expandSubagent("child-outage");
    expect(session.getDisclosureRevision()).toBe(3);
    failBacklog503 = true;

    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 3,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });
    await new Promise((r) => setTimeout(r, 20));
    for (const delay of [300, 600, 1200, 2400, 4800]) {
      expect(timers.runMatchingTimeout((ms) => ms === delay)).toBe(true);
      await new Promise((r) => setTimeout(r, 15));
    }
    expect(timers.getPendingTimeouts().some((t) => t.ms >= 300 && t.ms !== 1200)).toBe(false);
    expect(timers.getPendingTimeouts().filter((t) => t.ms === 1200).length).toBeLessThanOrEqual(1);
    expect(api.getReceived()).toHaveLength(0);

    // Outage ends and SSE is stale; pollIncrementalEvents() sees the unchanged rev 3 (<-> reconciled 2) and restarts resync!
    failBacklog503 = false;
    es.emit("error");
    await api.pollIncrementalEvents();
    await new Promise((r) => setTimeout(r, 30));

    const recoveredAfterPoll = api.getReceived().find((e) => e.id === "sub-outage");
    expect(recoveredAfterPoll).toBeDefined();
    expect(recoveredAfterPoll!.payload.logsHidden).toBe(false);
    expect(recoveredAfterPoll!.payload.toolLog).toBe("SYNTHETIC_OUTAGE_REVOKED_LOG");
    expect(getEl("g-feed").innerHTML).toContain("SYNTHETIC_OUTAGE_REVOKED_LOG");
  });

  test("Finding 6: live or newer backlog goal_update arriving during disclosure resync is preserved in #g-goal instead of being overwritten by stale statusData.currentGoal", async () => {
    const oldEmail = "old.goal@example.test";
    const liveEmail = "live.goal@example.test";
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });

    expect(
      session.ingest({
        id: "initial-goal",
        ts: 1_700_000_001_000,
        kind: "goal_update",
        goal: `Initial Goal before resync for ${oldEmail}`,
      }).status,
    ).toBe("emitted");
    expect(
      session.ingest({
        id: "initial-chat",
        ts: 1_700_000_002_000,
        kind: "message",
        role: "assistant",
        text: "Initial chat message",
      }).status,
    ).toBe("emitted");

    let guestId = "";
    let holdFinalPageForRev: number | null = null;
    let releaseFinalPage: (() => void) | null = null;
    let finalPageInFlightResolve: (() => void) | null = null;
    const finalPageInFlight = new Promise<void>((resolve) => {
      finalPageInFlightResolve = resolve;
    });
    let injectBacklogGoalAfterStatusRev: number | null = null;
    let simulateEvictedGoals = false;

    const { api, getEl, eventSources } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "GoalResyncViewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "synthetic-goal-resync-token",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        const statusSnapshot = session.getStatusForGuest(guestId);
        if (
          injectBacklogGoalAfterStatusRev !== null &&
          statusSnapshot.disclosureRevision === injectBacklogGoalAfterStatusRev
        ) {
          injectBacklogGoalAfterStatusRev = null;
          // Ingest a newer goal_update AFTER statusData was captured, BEFORE backlog pagination starts.
          expect(
            session.ingest({
              id: "backlog-newer-goal",
              ts: 1_700_000_004_000,
              kind: "goal_update",
              goal: "Newer Backlog Goal after status fetch",
            }).status,
          ).toBe("emitted");
        }
        return {
          ok: true,
          status: 200,
          json: async () => statusSnapshot,
        };
      }
      if (url.startsWith("/api/stream/events")) {
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        const rev = session.getDisclosureRevision();
        const level = session.getStream().disclosure.level;
        const allowedGuestViews =
          level === "chat_only" ? ["chat_only"] : ["all", "chat_only", "activity_only"];

        if (holdFinalPageForRev !== null && rev === holdFinalPageForRev && afterSeq === 0) {
          // Snapshot the final backlog page (up to statusData.latestSeq=2) BEFORE the live SSE goal_update
          // arrives, then hold it in flight so the live SSE goal_update must be buffered and merged.
          holdFinalPageForRev = null;
          const snapshotEvents = session.getRecentEventsForGuest(guestId, {
            afterSeq,
            limit,
            direction: "forward",
          });
          const snapshotCursor =
            snapshotEvents.length > 0 ? snapshotEvents[snapshotEvents.length - 1]!.seq : afterSeq;
          const heldPromise = new Promise<void>((resolve) => {
            releaseFinalPage = resolve;
          });
          finalPageInFlightResolve?.();
          await heldPromise;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: snapshotEvents,
              nextCursor: snapshotCursor,
              disclosureLevel: level,
              disclosureRevision: rev,
              allowedGuestViews,
            }),
          };
        }

        let events = session.getRecentEventsForGuest(guestId, {
          afterSeq,
          limit,
          direction: "forward",
        });
        if (simulateEvictedGoals) {
          events = events.filter((ev) => ev.kind !== "goal_update");
        }
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: level,
            disclosureRevision: rev,
            allowedGuestViews,
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 25));
    expect(eventSources.length).toBe(1);
    const es = eventSources[0]!;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 0,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    // Initial boot shows the initial goal.
    expect(getEl("g-goal").innerHTML).toContain("Initial Goal before resync");
    expect(getEl("g-goal").innerHTML).toContain(oldEmail);

    // Part A: Host enables redactPii: true (rev 0 -> 1). Hold the final backlog page (afterSeq=2) in flight
    // while a newer live SSE goal_update (seq 3) arrives.
    session.setDisclosure({ redactPii: true });
    expect(session.getDisclosureRevision()).toBe(1);
    holdFinalPageForRev = 1;

    const liveDelivered: unknown[] = [];
    const unsubscribe = session.subscribeGuest(guestId, (ev) => liveDelivered.push(ev));
    try {
      es.emit("disclosure", {
        level: "activity_plus_chat",
        disclosureRevision: 1,
        allowedGuestViews: ["all", "chat_only", "activity_only"],
      });

      await finalPageInFlight;

      // Fail-closed while resync is still in flight: old PII goal is cleared.
      expect(getEl("g-goal").textContent).toBe("Refreshing view…");
      expect(getEl("g-goal").innerHTML).not.toContain(oldEmail);

      // Ingest a newer goal_update (seq 3) while final backlog page is in flight and deliver it over SSE.
      expect(
        session.ingest({
          id: "live-resync-goal",
          ts: 1_700_000_003_000,
          kind: "goal_update",
          goal: `Live Goal during final resync page for ${liveEmail}`,
        }).status,
      ).toBe("emitted");
      expect(liveDelivered).toHaveLength(1);

      es.emit("stream_event", liveDelivered[0]);

      // Still fail-closed until the final backlog page completes!
      expect(getEl("g-goal").textContent).toBe("Refreshing view…");
      expect(getEl("g-goal").innerHTML).not.toContain(liveEmail);

      // Release the held final backlog page (nextCursor: 2) and wait for resync to finish.
      releaseFinalPage!();
      await new Promise((r) => setTimeout(r, 30));

      // Merged received list includes the live goal_update (seq 3) and #g-goal shows the newer redacted live goal!
      expect(api.getMaxSeq()).toBe(3);
      expect(api.getReceived().find((e) => e.id === "live-resync-goal")?.seq).toBe(3);
      expect(getEl("g-goal").innerHTML).toContain("Live Goal during final resync page");
      expect(getEl("g-goal").innerHTML).toContain("REDACTED:EMAIL");
      expect(getEl("g-goal").innerHTML).not.toContain(liveEmail);
      expect(getEl("g-goal").innerHTML).not.toContain(oldEmail);
      expect(getEl("g-goal").innerHTML).not.toContain("Initial Goal before resync");

      // Part B: Newer goal_update ingested AFTER statusData fetch and BEFORE backlog pagination (rev 1 -> 2).
      session.setDisclosure({ level: "chat_only" });
      expect(session.getDisclosureRevision()).toBe(2);
      injectBacklogGoalAfterStatusRev = 2;

      es.emit("disclosure", {
        level: "chat_only",
        disclosureRevision: 2,
        allowedGuestViews: ["chat_only"],
      });
      await new Promise((r) => setTimeout(r, 30));

      expect(api.getMaxSeq()).toBe(4);
      expect(getEl("g-goal").innerHTML).toContain("Newer Backlog Goal after status fetch");
      expect(getEl("g-goal").innerHTML).not.toContain("Live Goal during final resync page");

      // Part C: When retained backlog has no goal_update (evicted), resync falls back to statusData.currentGoal.
      session.setDisclosure({ level: "activity_plus_chat" });
      expect(session.getDisclosureRevision()).toBe(3);
      simulateEvictedGoals = true;

      es.emit("disclosure", {
        level: "activity_plus_chat",
        disclosureRevision: 3,
        allowedGuestViews: ["all", "chat_only", "activity_only"],
      });
      await new Promise((r) => setTimeout(r, 30));

      expect(api.getReceived().some((e) => e.kind === "goal_update")).toBe(false);
      expect(getEl("g-goal").innerHTML).toContain("Newer Backlog Goal after status fetch");
    } finally {
      unsubscribe();
    }
  });
});

describe("Astra re-review round 2: 9 hardening fixes", () => {
  test("Finding 1: top-level event id is redacted via redactIdentifier across all 5 event kinds and matches subagent parentEventId (live and retrospective)", () => {
    const parentEmail = "parent.ev@example.test";
    const goalEmail = "goal.ev@example.test";
    const fileEmail = "file.ev@example.test";
    const chatEmail = "chat.ev@example.test";
    const subEmail = "sub.ev@example.test";
    const allEmails = [parentEmail, goalEmail, fileEmail, chatEmail, subEmail];

    const runScenario = (retrospective: boolean) => {
      const session = new SharedStreamSession({
        publisher: { kind: "custom" },
        admissionMode: "auto",
        scope: { kind: "session", cutoff: { mode: "all" } },
        disclosure: { level: "activity_plus_chat", redactPii: !retrospective },
      });
      const guest = session.knock({ guestName: "Viewer" });

      session.ingest({
        id: `ev-goal-${goalEmail}`,
        ts: 1_700_000_001_000,
        kind: "goal_update",
        goal: "Ship event ID redaction",
      });
      session.ingest({
        id: `ev-tool-${parentEmail}`,
        ts: 1_700_000_002_000,
        kind: "tool_call",
        toolName: "Bash",
        summary: "Run check",
      });
      session.ingest({
        id: `ev-file-${fileEmail}`,
        ts: 1_700_000_003_000,
        kind: "file_change",
        filePath: "src/app.ts",
        changeType: "modify",
      });
      session.ingest({
        id: `ev-chat-${chatEmail}`,
        ts: 1_700_000_004_000,
        kind: "message",
        role: "assistant",
        text: "Done",
      });
      session.ingest({
        id: `ev-sub-${subEmail}`,
        ts: 1_700_000_005_000,
        kind: "subagent_event",
        parentEventId: `ev-tool-${parentEmail}`,
        childId: "child-worker-1",
        title: "Worker",
        status: "done",
      });

      if (retrospective) {
        session.setDisclosure({ redactPii: true });
      }

      const events = session.getRecentEventsForGuest(guest.guestId, { afterSeq: 0, limit: 20 });
      const status = session.getStatusForGuest(guest.guestId);
      const serialized = JSON.stringify({ events, status });
      for (const email of allEmails) {
        expect(serialized).not.toContain(email);
      }

      expect(events).toHaveLength(5);
      const ids = events.map((e) => e.id);
      expect(new Set(ids).size).toBe(5);
      for (const id of ids) {
        expect(id).toContain("[REDACTED:EMAIL]");
        expect(id).toMatch(/-id[0-9a-f]{8}$/);
      }

      const toolEv = events.find((e) => e.kind === "activity")!;
      const subEv = events.find((e) => e.kind === "subagent_summary")!;
      expect(subEv.kind).toBe("subagent_summary");
      if (subEv.kind === "subagent_summary") {
        expect(subEv.payload.parentEventId).toBe(toolEv.id);
      }
      expect(status.subagents).toHaveLength(1);
      expect(status.subagents[0]!.parentEventId).toBe(toolEv.id);
    };

    runScenario(false);
    runScenario(true);
  });

  test("Finding 2: distinct email speaker.id values keep distinct HMAC-suffixed redacted IDs in live projection and redactProjectedEvent", () => {
    const emailA = "alice.speaker@example.test";
    const emailB = "bob.speaker@example.test";

    const runScenario = (retrospective: boolean) => {
      const session = new SharedStreamSession({
        publisher: { kind: "custom" },
        admissionMode: "auto",
        scope: { kind: "session", cutoff: { mode: "all" } },
        disclosure: { level: "activity_plus_chat", redactPii: !retrospective },
      });
      const guest = session.knock({ guestName: "Viewer" });

      session.ingest({
        id: "msg-a-1",
        ts: 1_700_000_001_000,
        kind: "message",
        role: "user",
        speaker: { name: "Alice", kind: "human", id: emailA },
        text: "Hello from A",
      });
      session.ingest({
        id: "msg-b-1",
        ts: 1_700_000_002_000,
        kind: "message",
        role: "user",
        speaker: { name: "Bob", kind: "human", id: emailB },
        text: "Hello from B",
      });
      session.ingest({
        id: "msg-a-2",
        ts: 1_700_000_003_000,
        kind: "message",
        role: "user",
        speaker: { name: "Alice", kind: "human", id: emailA },
        text: "Second from A",
      });

      if (retrospective) {
        session.setDisclosure({ redactPii: true });
      }

      const events = session.getRecentEventsForGuest(guest.guestId, { afterSeq: 0, limit: 10 });
      const rawJson = JSON.stringify(events);
      expect(rawJson).not.toContain(emailA);
      expect(rawJson).not.toContain(emailB);

      const speakerIds = events.map((ev) =>
        ev.kind === "chat" ? ev.payload.speaker.id : undefined,
      );
      expect(speakerIds[0]).toMatch(/^\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
      expect(speakerIds[1]).toMatch(/^\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
      expect(speakerIds[0]).not.toBe(speakerIds[1]);
      expect(speakerIds[2]).toBe(speakerIds[0]);
    };

    runScenario(false);
    runScenario(true);
  });

  test("Finding 3: attachment mimeType strips parameters, validates RFC 6838, scrubs secrets/env/PII, and falls back to application/octet-stream (live and retrospective)", () => {
    const paramEmail = "mime.param@example.test";
    const envLiteral = "SYNTH_ENV_MIME_SECRET_987654";
    const valid127Subtype = "a".repeat(127);
    const invalid128Subtype = "a".repeat(128);

    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      envLiterals: [envLiteral],
      disclosure: {
        level: "activity_plus_chat",
        attachmentPolicy: "summary_only",
        redactPii: true,
      },
    });
    const guest = session.knock({ guestName: "Viewer" });

    session.ingest({
      id: "att-mime-msg",
      ts: 1_700_000_001_000,
      kind: "message",
      role: "user",
      text: "Attachments with tricky MIME types",
      attachments: [
        {
          id: "a1",
          name: "notes.txt",
          mimeType: `text/plain; name=${paramEmail}; charset=utf-8`,
          kind: "file",
          summary: "Note",
          dataBase64: Buffer.from("hello").toString("base64"),
        },
        {
          id: "a2",
          name: "bad-syntax.bin",
          mimeType: `application/vnd.${paramEmail}`,
          kind: "file",
          dataBase64: Buffer.from("bin").toString("base64"),
        },
        {
          id: "a3",
          name: "long-ok.bin",
          mimeType: `Application/${valid127Subtype}`,
          kind: "file",
          dataBase64: Buffer.from("ok").toString("base64"),
        },
        {
          id: "a4",
          name: "too-long.bin",
          mimeType: `application/${invalid128Subtype}`,
          kind: "file",
          dataBase64: Buffer.from("nope").toString("base64"),
        },
        {
          id: "a5",
          name: "env-in-mime.bin",
          mimeType: `application/x-${envLiteral}`,
          kind: "file",
          dataBase64: Buffer.from("secret").toString("base64"),
        },
      ],
    });

    const events = session.getRecentEventsForGuest(guest.guestId, { afterSeq: 0, limit: 10 });
    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain(paramEmail);
    expect(serialized).not.toContain(envLiteral);

    const chatEv = events[0]!;
    expect(chatEv.kind).toBe("chat");
    if (chatEv.kind === "chat") {
      const mimes = (chatEv.payload.attachments ?? []).map((a) => a.mimeType);
      expect(mimes).toEqual([
        "text/plain",
        "application/octet-stream",
        `application/${valid127Subtype}`,
        "application/octet-stream",
        "application/octet-stream",
      ]);
      // Confirm summary_only policy kept shared: false
      expect((chatEv.payload.attachments ?? []).every((a) => a.shared === false)).toBe(true);
    }

    // Also verify redactProjectedEvent sanitizes pre-existing projected events with PII/params in mimeType
    const pipeline = new RedactionPipeline({ envLiterals: [envLiteral] });
    const legacyProjected: ProjectedStreamEvent = {
      seq: 1,
      id: "legacy-att",
      ts: 1_700_000_001_000,
      kind: "chat",
      payload: {
        role: "user",
        speaker: { name: "User", kind: "human" },
        text: "Legacy",
        attachments: [
          {
            id: "att-legacy-1",
            name: "doc.txt",
            mimeType: `text/plain; name=${paramEmail}`,
            kind: "file",
            shared: false,
          },
          {
            id: "att-legacy-2",
            name: "phone.bin",
            mimeType: "application/x-090-1234-5678",
            kind: "file",
            shared: false,
          },
        ],
      },
      redactions: { count: 0, categories: [] },
    };
    const scrubbed = pipeline.redactProjectedEvent(legacyProjected, {
      level: "activity_plus_chat",
      includeRawStdout: false,
      includeRawFileContent: false,
      includeSubagentLogs: false,
      redactPii: true,
      attachmentPolicy: "summary_only",
    });
    expect(JSON.stringify(scrubbed)).not.toContain(paramEmail);
    expect(JSON.stringify(scrubbed)).not.toContain("090-1234-5678");
    if (scrubbed.kind === "chat") {
      expect(scrubbed.payload.attachments?.map((a) => a.mimeType)).toEqual([
        "text/plain",
        "application/octet-stream",
      ]);
    }
  });

  test("Finding 4: startup status@N followed by backlog@N+1 + opening SSE@N+1 reconciles BOTH status and backlog at N+1 instead of keeping stale title/goal", async () => {
    const piiEmail = "startup.race@example.test";
    const session = new SharedStreamSession({
      title: `Session for ${piiEmail}`,
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });
    session.ingest({
      id: "g-init",
      ts: 1_700_000_001_000,
      kind: "goal_update",
      goal: `Goal for ${piiEmail}`,
    });
    session.ingest({
      id: "m-init",
      ts: 1_700_000_002_000,
      kind: "message",
      role: "assistant",
      text: `Msg for ${piiEmail}`,
    });

    let guestId = "";
    let statusCalls = 0;
    let releaseFirstBacklog: (() => void) | null = null;
    const firstBacklogGate = new Promise<void>((resolve) => {
      releaseFirstBacklog = resolve;
    });
    let firstBacklogHeld = false;

    const { getEl, eventSources, doc } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "Viewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "tok-startup-race",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        statusCalls += 1;
        return {
          ok: true,
          status: 200,
          json: async () => session.getStatusForGuest(guestId),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        if (!firstBacklogHeld) {
          firstBacklogHeld = true;
          await firstBacklogGate;
        }
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        const events = session.getRecentEventsForGuest(guestId, { afterSeq, limit, direction: "forward" });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    // Wait for status@0 to resolve while initial backlog is still paused
    await new Promise((r) => setTimeout(r, 20));
    expect(statusCalls).toBe(1);
    expect(getEl("g-session-eyebrow").textContent).toContain(piiEmail);
    expect(getEl("g-goal").innerHTML).toContain(piiEmail);

    // Host toggles redactPii: true -> server advances to revision 1
    session.setDisclosure({ redactPii: true });
    expect(session.getDisclosureRevision()).toBe(1);

    // Release initial backlog (which returns revision 1) and send opening SSE at revision 1
    releaseFirstBacklog!();
    await new Promise((r) => setTimeout(r, 20));
    eventSources[0]!.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 1,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });
    await new Promise((r) => setTimeout(r, 30));

    // Both status and backlog MUST have been reconciled at revision 1 — no stale revision-0 PII left!
    expect(statusCalls).toBeGreaterThanOrEqual(2);
    expect(getEl("g-session-eyebrow").textContent).toContain("[REDACTED:EMAIL]");
    expect(getEl("g-session-eyebrow").textContent).not.toContain(piiEmail);
    expect(getEl("g-goal").innerHTML).toContain("REDACTED:EMAIL");
    expect(getEl("g-goal").innerHTML).not.toContain(piiEmail);
    expect(doc.getTitle()).not.toContain(piiEmail);
    expect(doc.getMeta("og:title")).not.toContain(piiEmail);
    expect(doc.getMeta("og:description")).not.toContain(piiEmail);
  });

  test("Finding 5: stale opening SSE disclosure frame closes EventSource immediately, drops replay rows, and schedules reconnect", async () => {
    const piiEmail = "stale.sse@example.test";
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: true },
    });
    // Advance disclosureRevision to 2
    session.setDisclosure({ redactPii: false });
    session.setDisclosure({ redactPii: true });
    expect(session.getDisclosureRevision()).toBe(2);

    session.ingest({
      id: "rev2-safe-msg",
      ts: 1_700_000_001_000,
      kind: "message",
      role: "assistant",
      text: `Safe message for ${piiEmail}`,
    });

    let guestId = "";
    const { api, getEl, eventSources, timers } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "Viewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "tok-stale-sse",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        return {
          ok: true,
          status: 200,
          json: async () => session.getStatusForGuest(guestId),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        const events = session.getRecentEventsForGuest(guestId, { afterSeq, limit, direction: "forward" });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 25));
    expect(eventSources).toHaveLength(1);
    const es1 = eventSources[0]!;
    expect(es1.closed).toBe(false);

    // Before opening disclosure frame, stream_event must be dropped (sseConnectionRevision === null)
    es1.emit("stream_event", {
      id: "pre-handshake-leak",
      seq: 99,
      ts: 1_700_000_002_000,
      kind: "chat",
      payload: { role: "assistant", speaker: { name: "Bot", kind: "agent" }, text: `Leak ${piiEmail}` },
      redactions: { count: 0, categories: [] },
    });
    expect(api.getReceived().some((e) => e.id === "pre-handshake-leak")).toBe(false);

    // Emit stale opening disclosure frame (rev 1 < observed rev 2)
    es1.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 1,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    // Stale EventSource must be closed immediately!
    expect(es1.closed).toBe(true);

    // Even if the stale connection emits replay rows afterward, they must be dropped
    es1.emit("stream_event", {
      id: "stale-replay-leak",
      seq: 100,
      ts: 1_700_000_003_000,
      kind: "chat",
      payload: { role: "assistant", speaker: { name: "Bot", kind: "agent" }, text: `Old replay ${piiEmail}` },
      redactions: { count: 0, categories: [] },
    });
    expect(api.getReceived().some((e) => e.id === "stale-replay-leak")).toBe(false);
    expect(getEl("g-feed").innerHTML).not.toContain(piiEmail);

    // A reconnect timer must have been scheduled and open a fresh EventSource
    expect(timers.runMatchingTimeout((ms) => ms === 250)).toBe(true);
    expect(eventSources).toHaveLength(2);
    const es2 = eventSources[1]!;
    expect(es2.closed).toBe(false);

    es2.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 2,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });
    es2.emit("stream_event", {
      id: "fresh-rev2-live",
      seq: 2,
      ts: 1_700_000_004_000,
      kind: "chat",
      payload: { role: "assistant", speaker: { name: "Bot", kind: "agent" }, text: "Fresh rev2 row" },
      redactions: { count: 0, categories: [] },
    });
    expect(api.getReceived().some((e) => e.id === "fresh-rev2-live")).toBe(true);
    expect(getEl("g-feed").innerHTML).toContain("Fresh rev2 row");
  });

  test("Finding 6: og:title, og:description, and document.title are cleared on fail-closed resync and updated with redacted title/goal on reconciliation", async () => {
    const piiEmail = "og.meta@example.test";
    const session = new SharedStreamSession({
      title: `Work on ${piiEmail}`,
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });
    session.ingest({
      id: "og-goal-1",
      ts: 1_700_000_001_000,
      kind: "goal_update",
      goal: `Deliver report to ${piiEmail}`,
    });

    let guestId = "";
    let failResyncWith503 = false;

    const { eventSources, timers, doc } = createGuestUiHarness(
      async (url) => {
        if (url === "/api/info") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
          };
        }
        if (url === "/api/knock") {
          const guest = session.knock({ guestName: "Viewer" });
          guestId = guest.guestId;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              guestId: guest.guestId,
              guestToken: "tok-og-meta",
              state: guest.state,
            }),
          };
        }
        if (url === "/api/stream/status") {
          if (failResyncWith503) {
            return { ok: false, status: 503, json: async () => ({ error: "unavailable" }) };
          }
          return {
            ok: true,
            status: 200,
            json: async () => session.getStatusForGuest(guestId),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          if (failResyncWith503) {
            return { ok: false, status: 503, json: async () => ({ error: "unavailable" }) };
          }
          const parsed = new URL(url, "https://guest.example.test");
          const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
          const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
          const events = session.getRecentEventsForGuest(guestId, { afterSeq, limit, direction: "forward" });
          const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events,
              nextCursor,
              disclosureLevel: session.getStream().disclosure.level,
              disclosureRevision: session.getDisclosureRevision(),
              allowedGuestViews: ["all", "chat_only", "activity_only"],
            }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
      {
        ogTitle: `peekfeed — Work on ${piiEmail}`,
        ogDescription: `Deliver report to ${piiEmail}`,
        documentTitle: `peekfeed — Work on ${piiEmail}`,
      },
    );

    await new Promise((r) => setTimeout(r, 20));
    const es = eventSources[0]!;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 0,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    // Pre-redaction metadata initially contains the email
    expect(doc.getMeta("og:title")).toContain(piiEmail);
    expect(doc.getMeta("og:description")).toContain(piiEmail);
    expect(doc.getTitle()).toContain(piiEmail);

    // Enable redactPii: true while backend briefly fails with 503
    session.setDisclosure({ redactPii: true });
    failResyncWith503 = true;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 1,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    // Fail-closed clearing must scrub og:title, og:description, and document.title IMMEDIATELY
    expect(doc.getMeta("og:title")).not.toContain(piiEmail);
    expect(doc.getMeta("og:description")).not.toContain(piiEmail);
    expect(doc.getTitle()).not.toContain(piiEmail);

    await new Promise((r) => setTimeout(r, 20));
    expect(doc.getMeta("og:title")).not.toContain(piiEmail);
    expect(doc.getMeta("og:description")).not.toContain(piiEmail);
    expect(doc.getTitle()).not.toContain(piiEmail);

    // Allow retry to succeed -> metadata updates to redacted title & goal
    failResyncWith503 = false;
    expect(timers.runMatchingTimeout((ms) => ms === 300)).toBe(true);
    await new Promise((r) => setTimeout(r, 30));

    expect(doc.getTitle()).toBe("peekfeed — Work on [REDACTED:EMAIL]");
    expect(doc.getMeta("og:title")).toBe("peekfeed — Work on [REDACTED:EMAIL]");
    expect(doc.getMeta("og:description")).toBe("Deliver report to [REDACTED:EMAIL]");
  });

  test("Finding 7: toggling redactPii OFF updates subagent ID mapping so expandSubagent(rawId) yields single status entry and logsHidden: false", () => {
    const rawChildId = "worker-alice@example.test";
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: false, redactPii: true },
    });
    const guest = session.knock({ guestName: "Viewer" });

    // 1. PII ON -> ingest child
    const first = session.ingest({
      id: "sub-toggle-1",
      ts: 1_700_000_001_000,
      kind: "subagent_event",
      parentEventId: "root-ev",
      childId: rawChildId,
      title: "Worker",
      status: "running",
      rawToolLog: "SYNTHETIC_LOG_1",
      rawTranscript: "SYNTHETIC_TX_1",
    });
    expect(first.status).toBe("emitted");
    if (first.status === "emitted" && first.event.kind === "subagent_summary") {
      expect(first.event.payload.childId).toMatch(/^\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
      expect(first.event.payload.logsHidden).toBe(true);
    }

    // 2. Toggle PII OFF -> expandSubagent(rawChildId) -> ingest new child event
    session.setDisclosure({ redactPii: false });
    const expandedIds = session.expandSubagent(rawChildId);
    expect(expandedIds).toEqual([rawChildId]);

    const second = session.ingest({
      id: "sub-toggle-2",
      ts: 1_700_000_002_000,
      kind: "subagent_event",
      parentEventId: "root-ev",
      childId: rawChildId,
      title: "Worker",
      status: "done",
      rawToolLog: "SYNTHETIC_LOG_2",
      rawTranscript: "SYNTHETIC_TX_2",
    });
    expect(second.status).toBe("emitted");
    if (second.status === "emitted" && second.event.kind === "subagent_summary") {
      expect(second.event.payload.childId).toBe(rawChildId);
      expect(second.event.payload.logsHidden).toBe(false);
      expect(second.event.payload.toolLog).toBe("SYNTHETIC_LOG_2");
      expect(second.event.payload.transcript).toBe("SYNTHETIC_TX_2");
    }

    // 3. Status tree has a SINGLE entry (no duplicate under old redacted alias!)
    const statusOff = session.getStatusForGuest(guest.guestId);
    expect(statusOff.subagents).toHaveLength(1);
    expect(statusOff.subagents[0]!.childId).toBe(rawChildId);
    expect(statusOff.subagents[0]!.status).toBe("done");

    // 4. Toggling PII back ON keeps single redacted entry and preserves expansion
    session.setDisclosure({ redactPii: true });
    const statusBackOn = session.getStatusForGuest(guest.guestId);
    expect(statusBackOn.subagents).toHaveLength(1);
    expect(statusBackOn.subagents[0]!.childId).toMatch(/^\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
    const third = session.ingest({
      id: "sub-toggle-3",
      ts: 1_700_000_003_000,
      kind: "subagent_event",
      parentEventId: "root-ev",
      childId: rawChildId,
      title: "Worker",
      status: "done",
      rawToolLog: "SYNTHETIC_LOG_3",
    });
    expect(third.status).toBe("emitted");
    if (third.status === "emitted" && third.event.kind === "subagent_summary") {
      expect(third.event.payload.logsHidden).toBe(false);
      expect(third.event.payload.toolLog).toBe("SYNTHETIC_LOG_3");
    }
  });

  test("Finding 8: pagehide followed by bfcache pageshow ({ persisted: true }) fail-closed clears, resyncs disclosure, and restarts SSE + timers", async () => {
    const piiEmail = "bfcache.restore@example.test";
    const session = new SharedStreamSession({
      title: `Session ${piiEmail}`,
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });
    session.ingest({
      id: "bf-goal",
      ts: 1_700_000_001_000,
      kind: "goal_update",
      goal: `Goal ${piiEmail}`,
    });
    session.ingest({
      id: "bf-msg",
      ts: 1_700_000_002_000,
      kind: "message",
      role: "assistant",
      text: `Hello ${piiEmail}`,
    });

    let guestId = "";
    const { api, getEl, eventSources, timers, doc } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "Viewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "tok-bfcache",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        return {
          ok: true,
          status: 200,
          json: async () => session.getStatusForGuest(guestId),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        const events = session.getRecentEventsForGuest(guestId, { afterSeq, limit, direction: "forward" });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 25));
    expect(eventSources).toHaveLength(1);
    const es1 = eventSources[0]!;
    es1.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 0,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });
    expect(timers.getPendingIntervalCount()).toBe(2);
    expect(getEl("g-feed").innerHTML).toContain(piiEmail);

    // 1. Dispatch pagehide -> closes SSE and clears intervals
    timers.triggerWindowEvent("pagehide");
    expect(es1.closed).toBe(true);
    expect(timers.getPendingIntervalCount()).toBe(0);

    // 2. While hidden in bfcache, host enables PII redaction
    session.setDisclosure({ redactPii: true });

    // 3. Dispatch pageshow with { persisted: true }
    timers.triggerWindowEvent("pageshow", { persisted: true });

    // Immediately fail-closed cleared before resync completes
    expect(getEl("g-goal").textContent).toBe("Refreshing view…");
    expect(getEl("g-feed").innerHTML).not.toContain(piiEmail);
    expect(doc.getMeta("og:title")).not.toContain(piiEmail);
    expect(doc.getMeta("og:description")).not.toContain(piiEmail);

    // SSE and timers restarted immediately
    expect(eventSources).toHaveLength(2);
    expect(eventSources[1]!.closed).toBe(false);
    expect(timers.getPendingIntervalCount()).toBe(2);

    // Wait for resyncAfterDisclosureChange to finish
    await new Promise((r) => setTimeout(r, 30));
    expect(getEl("g-session-eyebrow").textContent).toBe("Session [REDACTED:EMAIL]");
    expect(getEl("g-goal").innerHTML).toContain("REDACTED:EMAIL");
    expect(getEl("g-goal").innerHTML).not.toContain(piiEmail);
    expect(getEl("g-feed").innerHTML).toContain("REDACTED:EMAIL");
    expect(getEl("g-feed").innerHTML).not.toContain(piiEmail);
    expect(api.getReceived().some((e) => e.id === "bf-msg")).toBe(true);
  });

  test("Finding 9: PeekfeedSidecarServer.close() called immediately after start() settles start() promptly instead of hanging", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
    });
    const server = new PeekfeedSidecarServer({ session, port: 0 });

    const startPromise = server.start();
    const settled = startPromise
      .then(
        (val) => ({ status: "resolved" as const, val }),
        (err) => ({ status: "rejected" as const, err }),
      );

    await server.close();

    const outcome = await Promise.race([
      settled,
      new Promise<{ status: "timeout" }>((resolve) =>
        setTimeout(() => resolve({ status: "timeout" }), 1000),
      ),
    ]);

    expect(outcome.status).toBe("rejected");
    if (outcome.status === "rejected") {
      expect(String(outcome.err)).toMatch(/closed while starting/i);
    }

    // Server remains reusable after close-during-start
    const started = await server.start();
    try {
      expect(started.port).toBeGreaterThan(0);
      const res = await fetch(`${started.localUrl}/api/info`);
      expect(res.status).toBe(200);
    } finally {
      await server.close();
    }
  });
});

describe("Astra re-review round 3 regression tests", () => {
  test("Finding 1a: subscriber #1 enabling redactPii during ingest callback prevents subscriber #2 from receiving unredacted PII", () => {
    const piiEmail = "mid.delivery.pii@example.test";
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });
    const guest1 = session.knock({ guestName: "Guest1" });
    const guest2 = session.knock({ guestName: "Guest2" });

    const seenByGuest1: ProjectedStreamEvent[] = [];
    const seenByGuest2: ProjectedStreamEvent[] = [];

    session.subscribeGuest(guest1.guestId, (ev) => {
      seenByGuest1.push(ev);
      session.setDisclosure({ redactPii: true });
    });
    session.subscribeGuest(guest2.guestId, (ev) => {
      seenByGuest2.push(ev);
    });

    const result = session.ingest({
      id: "mid-delivery-pii-1",
      ts: 1_700_000_001_000,
      kind: "message",
      role: "assistant",
      text: `Reach out to ${piiEmail}`,
    });
    expect(result.status).toBe("emitted");
    expect(seenByGuest1).toHaveLength(1);
    expect(seenByGuest2).toHaveLength(1);
    expect(JSON.stringify(seenByGuest2[0])).not.toContain(piiEmail);
    expect(JSON.stringify(seenByGuest2[0])).toContain("[REDACTED:EMAIL]");
  });

  test("Finding 1b: subscriber #1 tightening to chat_only or revoking guest #2 during ingest callback drops delivery to subscriber #2", () => {
    // Part A: tighten to chat_only during tool_call delivery
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", includeRawStdout: true, redactPii: true },
    });
    const guest1 = session.knock({ guestName: "Guest1" });
    const guest2 = session.knock({ guestName: "Guest2" });

    const seenByGuest1: ProjectedStreamEvent[] = [];
    const seenByGuest2: ProjectedStreamEvent[] = [];

    session.subscribeGuest(guest1.guestId, (ev) => {
      seenByGuest1.push(ev);
      session.setDisclosure({ level: "chat_only" });
    });
    session.subscribeGuest(guest2.guestId, (ev) => {
      seenByGuest2.push(ev);
    });

    const res1 = session.ingest({
      id: "mid-delivery-tool-1",
      ts: 1_700_000_001_000,
      kind: "tool_call",
      toolName: "bash",
      summary: "Run secret audit",
      rawStdout: "SYNTHETIC_STDOUT_CONTENT",
    });
    expect(res1.status).toBe("emitted");
    if (res1.status === "emitted") {
      expect(res1.deliveredTo).toEqual([guest1.guestId]);
    }
    expect(seenByGuest1).toHaveLength(1);
    expect(seenByGuest2).toHaveLength(0);

    // Part B: disable includeRawStdout mid-delivery -> guest #2 gets sanitized event without rawStdout
    session.setDisclosure({ level: "activity_plus_chat", includeRawStdout: true });
    const session2 = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", includeRawStdout: true, redactPii: true },
    });
    const g2a = session2.knock({ guestName: "G2A" });
    const g2b = session2.knock({ guestName: "G2B" });
    const g2bSeen: ProjectedStreamEvent[] = [];
    session2.subscribeGuest(g2a.guestId, () => {
      session2.setDisclosure({ includeRawStdout: false });
    });
    session2.subscribeGuest(g2b.guestId, (ev) => {
      g2bSeen.push(ev);
    });
    session2.ingest({
      id: "mid-delivery-stdout-1",
      ts: 1_700_000_002_000,
      kind: "tool_call",
      toolName: "bash",
      summary: "Check stdout stripping",
      rawStdout: "SYNTHETIC_RAW_STDOUT_ONLY",
    });
    expect(g2bSeen).toHaveLength(1);
    expect(JSON.stringify(g2bSeen[0])).not.toContain("SYNTHETIC_RAW_STDOUT_ONLY");
    if (g2bSeen[0]?.kind === "activity") {
      expect(g2bSeen[0].payload.rawStdout).toBeUndefined();
      expect(g2bSeen[0].payload.suppressedFields).toContain("rawStdout");
    }

    // Part C: revoke guest #2 or stop session mid-delivery -> guest #2 receives nothing
    const session3 = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: true },
    });
    const g3a = session3.knock({ guestName: "G3A" });
    const g3b = session3.knock({ guestName: "G3B" });
    const g3bSeen: ProjectedStreamEvent[] = [];
    session3.subscribeGuest(g3a.guestId, () => {
      session3.revokeGuest(g3b.guestId, "revoked mid-fanout");
    });
    session3.subscribeGuest(g3b.guestId, (ev) => {
      g3bSeen.push(ev);
    });
    const res3 = session3.ingest({
      id: "mid-delivery-revoke-1",
      ts: 1_700_000_003_000,
      kind: "message",
      role: "assistant",
      text: "Revoked guest should never see this",
    });
    expect(res3.status).toBe("emitted");
    if (res3.status === "emitted") {
      expect(res3.deliveredTo).toEqual([g3a.guestId]);
    }
    expect(g3bSeen).toHaveLength(0);
  });

  test("Finding 2: status, Markdown, and freshness badge redact freshness.label & publisher.agentVersion and clear freshness badge during pending resync", async () => {
    const versionEmail = "ver.author@example.test";
    const freshnessEmail = "freshness.owner@example.test";
    const dummyLiteral = "SYNTH_AGENT_SECRET_LITERAL";
    const session = new SharedStreamSession({
      title: "Status & Freshness Test",
      publisher: {
        kind: "custom",
        agentVersion: `cli-2.0-${versionEmail}-${dummyLiteral}`,
        sessionId: "sess-normal",
      },
      freshness: {
        mode: "workspace_live",
        label: `Workspace Live (${freshnessEmail} / ${dummyLiteral})`,
        lastChatSyncAt: 1_700_000_001_000,
      },
      envLiterals: [dummyLiteral],
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });
    const directGuest = session.knock({ guestName: "DirectGuest" });

    // Even with redactPii: false, env literal is always redacted in status and Markdown
    const statusBefore = session.getStatusForGuest(directGuest.guestId);
    expect(statusBefore.publisher.agentVersion).not.toContain(dummyLiteral);
    expect(statusBefore.publisher.agentVersion).toContain("[REDACTED:ENV]");
    expect(statusBefore.publisher.agentVersion).toContain(versionEmail);
    expect(statusBefore.freshness?.label).not.toContain(dummyLiteral);
    expect(statusBefore.freshness?.label).toContain("[REDACTED:ENV]");
    expect(statusBefore.freshness?.label).toContain(freshnessEmail);

    const mdBefore = session.renderMarkdownContext();
    expect(mdBefore).not.toContain(dummyLiteral);
    expect(mdBefore).toContain(freshnessEmail);

    // Mount guest UI harness before redactPii is enabled
    let uiGuestId = "";
    let outage503 = false;
    const { getEl, eventSources, timers } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "FreshnessViewer" });
        uiGuestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "tok-freshness",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        if (outage503) {
          return { ok: false, status: 503, json: async () => ({ error: "503" }) };
        }
        return {
          ok: true,
          status: 200,
          json: async () => session.getStatusForGuest(uiGuestId),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        if (outage503) {
          return { ok: false, status: 503, json: async () => ({ error: "503" }) };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events: session.getRecentEventsForGuest(uiGuestId),
            nextCursor: 0,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 25));
    const es = eventSources[0]!;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 0,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    // Freshness badge initially shows unredacted email in label and tooltip
    expect(getEl("g-freshness-label").textContent).toContain(freshnessEmail);
    expect(getEl("g-freshness-pill").title).toContain(freshnessEmail);

    // Enable redactPii: true -> verify status & Markdown redact both agentVersion and freshness.label
    session.setDisclosure({ redactPii: true });

    const statusAfter = session.getStatusForGuest(directGuest.guestId);
    expect(statusAfter.publisher.agentVersion).not.toContain(versionEmail);
    expect(statusAfter.publisher.agentVersion).not.toContain(dummyLiteral);
    expect(statusAfter.publisher.agentVersion).toContain("[REDACTED:EMAIL]");
    expect(statusAfter.freshness?.label).not.toContain(freshnessEmail);
    expect(statusAfter.freshness?.label).not.toContain(dummyLiteral);
    expect(statusAfter.freshness?.label).toContain("[REDACTED:EMAIL]");

    const mdAfter = session.renderMarkdownContext();
    expect(mdAfter).not.toContain(freshnessEmail);
    expect(mdAfter).not.toContain(dummyLiteral);
    expect(mdAfter).toContain("[REDACTED:EMAIL]");

    // Simulate failed resync (HTTP 503) in guest UI -> freshness badge text & tooltip cleared immediately
    outage503 = true;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: session.getDisclosureRevision(),
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });
    expect(getEl("g-freshness-label").textContent).toBe("");
    expect(getEl("g-freshness-label").textContent).not.toContain(freshnessEmail);
    expect(getEl("g-freshness-pill").title).toBe("");
    expect(getEl("g-freshness-pill").title).not.toContain(freshnessEmail);
    expect(getEl("g-freshness-pill").className).toContain("hidden");

    await new Promise((r) => setTimeout(r, 25));
    expect(getEl("g-freshness-label").textContent).not.toContain(freshnessEmail);
    expect(getEl("g-freshness-pill").title).not.toContain(freshnessEmail);

    // Recover resync -> freshness badge shows redacted label & tooltip
    outage503 = false;
    expect(timers.runMatchingTimeout((ms) => ms === 300)).toBe(true);
    await new Promise((r) => setTimeout(r, 25));
    expect(getEl("g-freshness-label").textContent).not.toContain(freshnessEmail);
    expect(getEl("g-freshness-label").textContent).toContain("[REDACTED:EMAIL]");
    expect(getEl("g-freshness-pill").title).not.toContain(freshnessEmail);
    expect(getEl("g-freshness-pill").title).toContain("[REDACTED:EMAIL]");
    expect(getEl("g-freshness-pill").className).not.toContain("hidden");
  });

  test("Finding 3: mixed env-literal + PII subagent IDs derive from canonical raw identity without double hashing, track splitting, or losing expansion", () => {
    const dummyLiteral = "SYNTH_SUBAGENT_SECRET_77";
    const parentEmail = "parent.mix@example.test";
    const childEmail = "child.mix@example.test";
    const eventEmail = "event.mix@example.test";
    const rawParentId = `parent-${dummyLiteral}-${parentEmail}`;
    const rawChildId = `child-${dummyLiteral}-${childEmail}`;
    const rawParentEventId = `ev-${dummyLiteral}-${eventEmail}`;

    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      envLiterals: [dummyLiteral],
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: {
        level: "activity_plus_chat",
        includeSubagentLogs: false,
        redactPii: false,
      },
    });
    const guest = session.knock({ guestName: "MixViewer" });

    // 1. Ingest running parent and child while redactPii: false
    const parentRun = session.ingest({
      id: `sub-parent-run-${dummyLiteral}-${eventEmail}`,
      ts: 1_700_000_001_000,
      kind: "subagent_event",
      parentEventId: rawParentEventId,
      childId: rawParentId,
      title: "Parent Worker",
      status: "running",
    });
    expect(parentRun.status).toBe("emitted");

    const childRun = session.ingest({
      id: `sub-child-run-${dummyLiteral}-${eventEmail}`,
      ts: 1_700_000_002_000,
      kind: "subagent_event",
      parentEventId: rawParentEventId,
      parentChildId: rawParentId,
      childId: rawChildId,
      title: "Child Worker",
      status: "running",
      rawToolLog: "SYNTH_TOOL_LOG_RUNNING",
      rawTranscript: "SYNTH_TRANSCRIPT_RUNNING",
    });
    expect(childRun.status).toBe("emitted");
    const initialProjectedChildId =
      childRun.status === "emitted" && childRun.event.kind === "subagent_summary"
        ? childRun.event.payload.childId
        : "";
    expect(initialProjectedChildId).toContain("[REDACTED:ENV]");
    expect(initialProjectedChildId).not.toContain(dummyLiteral);

    // Expand the child using its projected ID before toggling redactPii ON
    session.expandSubagent(initialProjectedChildId);

    // 2. Enable redactPii: true -> rescrub retained state from canonical raw IDs
    session.setDisclosure({ redactPii: true });

    // 3. Ingest done events for parent and child under redactPii: true
    const parentDone = session.ingest({
      id: `sub-parent-done-${dummyLiteral}-${eventEmail}`,
      ts: 1_700_000_003_000,
      kind: "subagent_event",
      parentEventId: rawParentEventId,
      childId: rawParentId,
      title: "Parent Worker",
      status: "done",
      summary: "Parent finished",
    });
    expect(parentDone.status).toBe("emitted");

    const childDone = session.ingest({
      id: `sub-child-done-${dummyLiteral}-${eventEmail}`,
      ts: 1_700_000_004_000,
      kind: "subagent_event",
      parentEventId: rawParentEventId,
      parentChildId: rawParentId,
      childId: rawChildId,
      title: "Child Worker",
      status: "done",
      summary: "Child finished",
      rawToolLog: "SYNTH_TOOL_LOG_DONE",
      rawTranscript: "SYNTH_TRANSCRIPT_DONE",
    });
    expect(childDone.status).toBe("emitted");

    // Verify SINGLE parent root with SINGLE completed child track (no split!)
    const status = session.getStatusForGuest(guest.guestId);
    expect(status.subagents).toHaveLength(1);
    const parentTrack = status.subagents[0]!;
    expect(parentTrack.status).toBe("done");
    expect(parentTrack.children).toHaveLength(1);
    const childTrack = parentTrack.children[0]!;
    expect(childTrack.status).toBe("done");
    expect(childTrack.parentChildId).toBe(parentTrack.childId);

    // Verify single -id<8hex> suffix (no double-hashing) and zero leaked secrets or PII
    const singleSuffixRe = /-id[0-9a-f]{8}$/;
    const doubleSuffixRe = /-id[0-9a-f]{8}-id[0-9a-f]{8}/;
    expect(parentTrack.childId).toMatch(singleSuffixRe);
    expect(parentTrack.childId).not.toMatch(doubleSuffixRe);
    expect(childTrack.childId).toMatch(singleSuffixRe);
    expect(childTrack.childId).not.toMatch(doubleSuffixRe);
    expect(childTrack.parentEventId).toMatch(singleSuffixRe);
    expect(childTrack.parentEventId).not.toMatch(doubleSuffixRe);

    const statusJson = JSON.stringify(status);
    for (const secret of [dummyLiteral, parentEmail, childEmail, eventEmail]) {
      expect(statusJson).not.toContain(secret);
    }

    // Verify expansion state was preserved: completed event has logsHidden: false & matching childId
    expect(childDone.status === "emitted" && childDone.event.kind === "subagent_summary").toBe(true);
    if (childDone.status === "emitted" && childDone.event.kind === "subagent_summary") {
      expect(childDone.event.payload.childId).toBe(childTrack.childId);
      expect(childDone.event.payload.parentChildId).toBe(parentTrack.childId);
      expect(childDone.event.payload.parentEventId).toBe(childTrack.parentEventId);
      expect(childDone.event.payload.logsHidden).toBe(false);
      expect(childDone.event.payload.toolLog).toBe("SYNTH_TOOL_LOG_DONE");
      expect(childDone.event.payload.transcript).toBe("SYNTH_TRANSCRIPT_DONE");
    }

    // Verify retained running and done events for the child share the exact same canonical IDs
    const events = session.getRecentEventsForGuest(guest.guestId);
    const childEvents = events.filter(
      (e): e is Extract<ProjectedStreamEvent, { kind: "subagent_summary" }> =>
        e.kind === "subagent_summary" && e.payload.title === "Child Worker",
    );
    expect(childEvents).toHaveLength(2);
    expect(childEvents[0]!.payload.childId).toBe(childTrack.childId);
    expect(childEvents[1]!.payload.childId).toBe(childTrack.childId);
    expect(childEvents[0]!.payload.parentChildId).toBe(parentTrack.childId);
    expect(childEvents[1]!.payload.parentChildId).toBe(parentTrack.childId);
    expect(childEvents[0]!.payload.parentEventId).toBe(childTrack.parentEventId);
    expect(childEvents[1]!.payload.parentEventId).toBe(childTrack.parentEventId);
    expect(childEvents[0]!.id).not.toMatch(doubleSuffixRe);
    expect(childEvents[1]!.id).not.toMatch(doubleSuffixRe);
    expect(session.getExpandedSubagentIds()).toEqual([childTrack.childId]);
  });

  test("Finding 4: tightening disclosure to chat_only clears selected email filename from #g-files-toggle as well as #g-files", async () => {
    const emailFile = "src/invoice-billing@example.test.ts";
    const session = new SharedStreamSession({
      title: "Files Toggle Clear Test",
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });
    session.ingest({
      id: "chat-only-file-1",
      ts: 1_700_000_001_000,
      kind: "file_change",
      filePath: emailFile,
      changeType: "modify",
      diffSummary: "Updated invoice",
    });
    session.ingest({
      id: "chat-only-msg-1",
      ts: 1_700_000_002_000,
      kind: "message",
      role: "assistant",
      text: "Public chat reply",
    });

    let guestId = "";
    const { api, getEl, eventSources } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "ChatOnlyViewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "tok-files-toggle",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        return {
          ok: true,
          status: 200,
          json: async () => session.getStatusForGuest(guestId),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        const events = session.getRecentEventsForGuest(guestId, { afterSeq, limit, direction: "forward" });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews:
              session.getStream().disclosure.level === "chat_only"
                ? ["chat_only"]
                : ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 25));
    const es = eventSources[0]!;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 0,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    // Open files drawer and select the file whose basename contains an email
    getEl("g-files-toggle").dispatchEvent("click");
    api.toggleFileFilter(emailFile);
    expect(getEl("g-files-toggle").textContent).toContain("billing@example.test");
    expect(getEl("g-files-toggle").getAttribute("aria-expanded")).toBe("true");
    expect(getEl("g-files-toggle").classList.contains("has-filter")).toBe(true);
    expect(getEl("g-files").innerHTML).toContain("billing@example.test");

    // Host tightens to chat_only -> activeFiles becomes []
    session.setDisclosure({ level: "chat_only" });
    es.emit("disclosure", {
      level: "chat_only",
      disclosureRevision: session.getDisclosureRevision(),
      allowedGuestViews: ["chat_only"],
    });

    // Immediately and after resync settles under chat_only, #g-files-toggle and #g-files must contain NO email
    expect(getEl("g-files-toggle").textContent).toBe("0 files ▸");
    expect(getEl("g-files-toggle").textContent).not.toContain("billing@example.test");
    expect(getEl("g-files-toggle").getAttribute("aria-expanded")).toBe("false");
    expect(getEl("g-files-toggle").classList.contains("has-filter")).toBe(false);
    expect(getEl("g-files-toggle").classList.contains("hidden")).toBe(true);
    expect(getEl("g-files").innerHTML).not.toContain("billing@example.test");
    expect(api.getSelectedFileFilter()).toBeNull();

    await new Promise((r) => setTimeout(r, 30));

    expect(getEl("g-files-toggle").textContent).toBe("0 files ▸");
    expect(getEl("g-files-toggle").textContent).not.toContain("billing@example.test");
    expect(getEl("g-files-toggle").getAttribute("aria-expanded")).toBe("false");
    expect(getEl("g-files-toggle").classList.contains("has-filter")).toBe(false);
    expect(getEl("g-files-toggle").classList.contains("hidden")).toBe(true);
    expect(getEl("g-files").innerHTML).toBe("");
    expect(api.getSelectedFileFilter()).toBeNull();
  });
});

describe("Astra round 4 Finding 5: launcher advertised ingest URL enforces strict atomic batch validation", () => {
  test("shared strict validators reject malformed events, out-of-range timestamps, and sparse arrays", () => {
    const validGoal = {
      id: "valid-goal-1",
      ts: 1_700_000_000_000,
      kind: "goal_update",
      goal: "Ship strict validation",
    };
    expect(isValidRawEvent(validGoal)).toBe(true);
    expect(isValidRawEventBatch([validGoal])).toBe(true);
    expect(isValidRawEventBatch([])).toBe(true);

    // Out-of-range JS Date timestamps
    expect(isValidRawEvent({ ...validGoal, ts: 1e20 })).toBe(false);
    expect(isValidRawEvent({ ...validGoal, ts: -8_640_000_000_000_001 })).toBe(false);
    // Boundary JS Date timestamps are valid
    expect(isValidRawEvent({ ...validGoal, ts: 8_640_000_000_000_000 })).toBe(true);
    expect(isValidRawEvent({ ...validGoal, ts: -8_640_000_000_000_000 })).toBe(true);

    // Sparse array with an empty slot must be rejected
    const sparse: unknown[] = [];
    sparse[1] = validGoal;
    expect(isValidRawEventBatch(sparse)).toBe(false);
  });

  test("launcher POST /api/host/ingest atomically rejects mixed valid + invalid batches with HTTP 400 and zero emitted events", async () => {
    const tmpRoot = mkdtempSync(join(tmpdir(), "peekfeed-launcher-ingest-"));
    const workspaceDir = join(tmpRoot, "repo");
    const consentConfigDir = join(tmpRoot, "config");
    mkdirSync(workspaceDir, { recursive: true, mode: 0o755 });
    mkdirSync(consentConfigDir, { recursive: true });

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      port: 0,
      consentConfigDir,
      disableControlFile: true,
      discoverOptions: {
        workspaceDir,
        includeDefaultAgentDirs: false,
      },
      renderHtml: () => "<html><body>launcher</body></html>",
    });

    try {
      const started = await launcher.start();
      const bootstrapRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(bootstrapRes.status).toBe(200);
      const { sessionBearer } = (await bootstrapRes.json()) as { sessionBearer: string };

      const getHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        "Sec-Fetch-Site": "same-origin",
      };
      const postHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        "Content-Type": "application/json",
        Origin: started.localUrl,
        "Sec-Fetch-Site": "same-origin",
      };

      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "t3_ingest", title: "Strict launcher ingest test" },
          admissionMode: "auto",
        }),
      });
      expect(startRes.status).toBe(200);
      const share = (await startRes.json()) as ActiveShareSummary;
      expect(share.ingestUrl).toBe(`${started.localUrl}/api/host/ingest`);

      const hostMeta = JSON.parse(readFileSync(join(workspaceDir, share.hostMetaPath), "utf8")) as {
        hostToken: string;
        ingestUrl: string;
      };
      expect(hostMeta.ingestUrl).toBe(share.ingestUrl);

      const ingestHeaders = {
        Authorization: `Bearer ${hostMeta.hostToken}`,
        "Content-Type": "application/json",
      };

      const knockRes = await fetch(`${share.localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "StrictIngestObserver" }),
      });
      expect(knockRes.status).toBe(201);
      const { guestToken } = (await knockRes.json()) as { guestToken: string };
      const guestHeaders = { Authorization: `Bearer ${guestToken}` };

      const validTs = Date.now() + 5_000;
      const validPrefixEvent = {
        id: "valid-prefix-must-not-emit",
        ts: validTs,
        kind: "goal_update",
        goal: "Must not emit when sibling is invalid",
      };

      const invalidEvents: unknown[] = [
        // Out-of-range Date timestamps
        { id: "bad-ts-high", ts: 1e20, kind: "goal_update", goal: "Out of range high" },
        { id: "bad-ts-low", ts: -1e20, kind: "goal_update", goal: "Out of range low" },
        { id: "bad-ts-max-plus-1", ts: 8_640_000_000_000_001, kind: "goal_update", goal: "Max + 1" },
        { id: "bad-ts-min-minus-1", ts: -8_640_000_000_000_001, kind: "goal_update", goal: "Min - 1" },
        // Blank id
        { id: "   ", ts: validTs + 1000, kind: "goal_update", goal: "Whitespace id" },
        // Malformed kind-specific payload fields
        { id: "bad-goal-missing", ts: validTs + 1000, kind: "goal_update" },
        { id: "bad-goal-blank", ts: validTs + 1000, kind: "goal_update", goal: "   " },
        { id: "bad-msg-role", ts: validTs + 1000, kind: "message", role: "superadmin", text: "hi" },
        { id: "bad-msg-text", ts: validTs + 1000, kind: "message", role: "assistant", text: 42 },
        { id: "bad-msg-speaker", ts: validTs + 1000, kind: "message", role: "user", text: "hi", speaker: { name: "A", kind: "invalid" } },
        { id: "bad-msg-attachments", ts: validTs + 1000, kind: "message", role: "user", text: "hi", attachments: [{ id: "a1", name: "f.txt", mimeType: "text/plain", kind: "audio" }] },
        { id: "bad-tool-name", ts: validTs + 1000, kind: "tool_call", toolName: "", summary: "ok" },
        { id: "bad-tool-stdout", ts: validTs + 1000, kind: "tool_call", toolName: "Bash", summary: "ok", rawStdout: ["not-a-string"] },
        { id: "bad-fc-type", ts: validTs + 1000, kind: "file_change", filePath: "src/app.ts", changeType: "chmod" },
        { id: "bad-sub-status", ts: validTs + 1000, kind: "subagent_event", parentEventId: "p1", childId: "c1", title: "Worker", status: "unknown" },
        { id: "bad-sub-touched", ts: validTs + 1000, kind: "subagent_event", parentEventId: "p1", childId: "c1", title: "Worker", status: "done", touchedFiles: ["ok.ts", 123] },
        { id: "bad-ctx-overflow", ts: validTs + 1000, kind: "goal_update", goal: "ok", context: { observedPathsOverflowed: false } },
      ];

      for (const badEvent of invalidEvents) {
        // Mixed valid + invalid batch must fail atomically with HTTP 400.
        const batchRes = await fetch(share.ingestUrl, {
          method: "POST",
          headers: ingestHeaders,
          body: JSON.stringify({ events: [validPrefixEvent, badEvent] }),
        });
        expect(batchRes.status).toBe(400);

        // Single invalid event must also fail with HTTP 400.
        const singleRes = await fetch(share.ingestUrl, {
          method: "POST",
          headers: ingestHeaders,
          body: JSON.stringify(badEvent),
        });
        expect(singleRes.status).toBe(400);
      }

      // Zero events were emitted to either host state or guest stream!
      const stateAfterReject = (await (
        await fetch(`${started.localUrl}/api/host/shares/${share.shareId}/state`, {
          headers: getHeaders,
        })
      ).json()) as {
        events: ProjectedStreamEvent[];
        status: { latestSeq: number; currentGoal?: string };
      };
      expect(stateAfterReject.events).toEqual([]);
      expect(stateAfterReject.status.latestSeq).toBe(0);
      expect(stateAfterReject.status.currentGoal).toBeUndefined();

      const guestEventsAfterReject = (await (
        await fetch(`${share.localUrl}/api/stream/events`, { headers: guestHeaders })
      ).json()) as { events: ProjectedStreamEvent[] };
      expect(guestEventsAfterReject.events).toEqual([]);

      // /context.md stays healthy with HTTP 200.
      const contextBeforeValid = await fetch(`${share.localUrl}/context.md`);
      expect(contextBeforeValid.status).toBe(200);

      // Valid batch (including JS Date boundaries) succeeds cleanly with HTTP 200.
      const validBatchRes = await fetch(share.ingestUrl, {
        method: "POST",
        headers: ingestHeaders,
        body: JSON.stringify({
          events: [
            {
              id: "ok-launcher-goal",
              ts: validTs + 5_000,
              kind: "goal_update",
              goal: "Valid launcher batch goal",
            },
            {
              id: "ok-launcher-msg",
              ts: 8_640_000_000_000_000,
              kind: "message",
              role: "assistant",
              text: "Valid launcher batch message",
            },
          ],
        }),
      });
      expect(validBatchRes.status).toBe(200);
      const validBatchBody = (await validBatchRes.json()) as {
        accepted: number;
        dropped: number;
      };
      expect(validBatchBody.accepted).toBe(2);
      expect(validBatchBody.dropped).toBe(0);

      const guestEventsAfterValid = (await (
        await fetch(`${share.localUrl}/api/stream/events`, { headers: guestHeaders })
      ).json()) as { events: ProjectedStreamEvent[] };
      expect(guestEventsAfterValid.events.map((e) => e.id)).toEqual([
        "ok-launcher-goal",
        "ok-launcher-msg",
      ]);

      const contextAfterValid = await fetch(`${share.localUrl}/context.md`);
      expect(contextAfterValid.status).toBe(200);
      expect(await contextAfterValid.text()).toContain("Valid launcher batch goal");
    } finally {
      await launcher.close();
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});

describe("Astra re-review round 4: cross-transport MCP pagination & subagent parentEventId alias retention", () => {
  test("Finding 1: peek_recent_events returns identical pages across HTTP /mcp and stdio MCP transports for omitted afterSeq and explicit afterSeq: 0", async () => {
    const session = new SharedStreamSession({
      title: "Cross-Transport Pagination Test",
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
    });

    for (let i = 1; i <= 100; i += 1) {
      const res = session.ingest({
        id: `ev-${i}`,
        ts: 1_700_000_000_000 + i * 1000,
        kind: "tool_call",
        toolName: "Read",
        summary: `Read file ${i}`,
      });
      expect(res.status).toBe("emitted");
    }

    // Verify core SharedStreamSession semantics directly too:
    // omitted afterSeq -> latest 51..100; explicit afterSeq: 0 -> forward 1..50
    const directLatest = session.getHostPreviewEvents({ limit: 50 });
    expect(directLatest.map((e) => e.seq)).toEqual(Array.from({ length: 50 }, (_, i) => i + 51));
    const directForward = session.getHostPreviewEvents({ afterSeq: 0, limit: 50 });
    expect(directForward.map((e) => e.seq)).toEqual(Array.from({ length: 50 }, (_, i) => i + 1));

    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();
    try {
      const knockRes = await fetch(`${localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "CrossTransportViewer" }),
      });
      expect(knockRes.status).toBe(201);
      const { guestToken } = (await knockRes.json()) as { guestToken: string };
      const authHeaders = {
        Authorization: `Bearer ${guestToken}`,
        "Content-Type": "application/json",
      };

      type RecentEventsToolResult = {
        events: ProjectedStreamEvent[];
        nextCursor: number;
      };

      // Helper 1: Call peek_recent_events via HTTP POST /mcp (LocalGuestStreamClient)
      let httpRpcId = 1;
      const callHttpMcp = async (args: Record<string, unknown>): Promise<RecentEventsToolResult> => {
        const res = await fetch(`${localUrl}/mcp`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: httpRpcId++,
            method: "tools/call",
            params: { name: "peek_recent_events", arguments: args },
          }),
        });
        expect(res.status).toBe(200);
        const body = (await res.json()) as {
          result: { isError: boolean; structuredContent: RecentEventsToolResult };
        };
        expect(body.result.isError).toBe(false);
        return body.result.structuredContent;
      };

      // Helper 2: Call peek_recent_events via stdio MCP (serveMcpOverStdio + RemoteHttpStreamClient)
      const stdioInput = new PassThrough();
      const stdioOutput = new PassThrough();
      const remoteClient = new RemoteHttpStreamClient(localUrl, guestToken);
      const stdioServer = serveMcpOverStdio(remoteClient, stdioInput, stdioOutput);
      const pendingById = new Map<number, (resp: { result: { isError: boolean; structuredContent: RecentEventsToolResult } }) => void>();
      let stdoutBuf = "";
      stdioOutput.on("data", (chunk: Buffer) => {
        stdoutBuf += chunk.toString("utf8");
        let nlIdx = stdoutBuf.indexOf("\n");
        while (nlIdx >= 0) {
          const line = stdoutBuf.slice(0, nlIdx).trim();
          stdoutBuf = stdoutBuf.slice(nlIdx + 1);
          if (line) {
            const parsed = JSON.parse(line) as {
              id: number;
              result: { isError: boolean; structuredContent: RecentEventsToolResult };
            };
            const resolver = pendingById.get(parsed.id);
            if (resolver) {
              pendingById.delete(parsed.id);
              resolver(parsed);
            }
          }
          nlIdx = stdoutBuf.indexOf("\n");
        }
      });

      let stdioRpcId = 100;
      const callStdioMcp = (args: Record<string, unknown>): Promise<RecentEventsToolResult> => {
        const id = stdioRpcId++;
        return new Promise((resolve) => {
          pendingById.set(id, (resp) => {
            expect(resp.result.isError).toBe(false);
            resolve(resp.result.structuredContent);
          });
          stdioInput.write(
            `${JSON.stringify({
              jsonrpc: "2.0",
              id,
              method: "tools/call",
              params: { name: "peek_recent_events", arguments: args },
            })}\n`,
          );
        });
      };

      try {
        const expectedLatestSeqs = Array.from({ length: 50 }, (_, i) => i + 51);
        const expectedEarliestSeqs = Array.from({ length: 50 }, (_, i) => i + 1);

        // 1. Omitted afterSeq (default limit 50): BOTH transports return latest page 51..100
        const [httpOmitted, stdioOmitted] = await Promise.all([
          callHttpMcp({}),
          callStdioMcp({}),
        ]);
        expect(httpOmitted.events.map((e) => e.seq)).toEqual(expectedLatestSeqs);
        expect(stdioOmitted.events.map((e) => e.seq)).toEqual(expectedLatestSeqs);
        expect(httpOmitted.nextCursor).toBe(100);
        expect(stdioOmitted.nextCursor).toBe(100);

        // 2. Explicit afterSeq: 0 (default limit 50): BOTH transports return earliest page 1..50
        const [httpZero, stdioZero] = await Promise.all([
          callHttpMcp({ afterSeq: 0 }),
          callStdioMcp({ afterSeq: 0 }),
        ]);
        expect(httpZero.events.map((e) => e.seq)).toEqual(expectedEarliestSeqs);
        expect(stdioZero.events.map((e) => e.seq)).toEqual(expectedEarliestSeqs);
        expect(httpZero.nextCursor).toBe(50);
        expect(stdioZero.nextCursor).toBe(50);

        // 3. Follow-up page afterSeq: 50: BOTH transports return 51..100
        const [httpPage2, stdioPage2] = await Promise.all([
          callHttpMcp({ afterSeq: 50 }),
          callStdioMcp({ afterSeq: 50 }),
        ]);
        expect(httpPage2.events.map((e) => e.seq)).toEqual(expectedLatestSeqs);
        expect(stdioPage2.events.map((e) => e.seq)).toEqual(expectedLatestSeqs);
        expect(httpPage2.nextCursor).toBe(100);
        expect(stdioPage2.nextCursor).toBe(100);

        // 4. Cursor at tip (afterSeq: 100): BOTH return empty list and preserve cursor 100
        const [httpTip, stdioTip] = await Promise.all([
          callHttpMcp({ afterSeq: 100 }),
          callStdioMcp({ afterSeq: 100 }),
        ]);
        expect(httpTip.events).toEqual([]);
        expect(stdioTip.events).toEqual([]);
        expect(httpTip.nextCursor).toBe(100);
        expect(stdioTip.nextCursor).toBe(100);
      } finally {
        stdioServer.close();
      }
    } finally {
      await sidecar.close();
    }
  });

  test("Finding 2: alias eviction after 1,025 projected IDs preserves canonical parentEventId for a still-tracked subagent across redactPii rescrub", () => {
    const dummyEnv = "SYNTH_EVICT_ENV_LITERAL_88421";
    const syntheticEmail = "parent.owner@example.test";
    const rawParentEventId = `parent-${dummyEnv}-${syntheticEmail}`;
    const rawChildId = "tracked-child-1";

    const session = new SharedStreamSession({
      title: "Alias Eviction Subagent ParentId Test",
      publisher: { kind: "custom" },
      envLiterals: [dummyEnv],
      admissionMode: "auto",
      maxBufferedEvents: 1,
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: {
        level: "activity_plus_chat",
        includeSubagentLogs: false,
        redactPii: false,
      },
    });
    const guest = session.knock({ guestName: "SubagentViewer" });

    // 1. Ingest initial subagent event with a parentEventId containing BOTH env literal and email
    const initial = session.ingest({
      id: "sub-initial-1",
      ts: 1_700_000_001_000,
      kind: "subagent_event",
      parentEventId: rawParentEventId,
      childId: rawChildId,
      title: "Long-Lived Worker",
      status: "running",
    });
    expect(initial.status).toBe("emitted");
    if (initial.status === "emitted" && initial.event.kind === "subagent_summary") {
      expect(initial.event.payload.parentEventId).toContain("[REDACTED:ENV]");
      expect(initial.event.payload.parentEventId).toContain(syntheticEmail);
      expect(initial.event.payload.parentEventId).not.toContain(dummyEnv);
    }

    // 2. Ingest 1,025 subsequent events whose raw IDs project to distinct aliases (>1,024 map cap)
    // With maxBufferedEvents: 1, the original subagent event is evicted from event history AND
    // the bounded eventIdAliasToRaw map evicts the oldest entries.
    for (let i = 1; i <= 1025; i += 1) {
      const filler = session.ingest({
        id: `filler-${dummyEnv}-${i}`,
        ts: 1_700_000_001_000 + i * 1000,
        kind: "tool_call",
        toolName: "Read",
        summary: `Step ${i}`,
      });
      expect(filler.status).toBe("emitted");
    }

    // Confirm history only retains the 1 most recent event while subagent remains tracked
    expect(session.getRecentEventsForGuest(guest.guestId)).toHaveLength(1);
    expect(session.getStatusForGuest(guest.guestId).subagents).toHaveLength(1);

    // 3. Enable redactPii: true -> rescrubRetainedState() must derive parentEventId from canonical raw identity
    session.setDisclosure({ redactPii: true });

    // 4. Ingest a fresh update for the same child with the original raw parentEventId
    const freshUpdate = session.ingest({
      id: "sub-update-done-1",
      ts: 1_700_005_000_000,
      kind: "subagent_event",
      parentEventId: rawParentEventId,
      childId: rawChildId,
      title: "Long-Lived Worker",
      status: "done",
      summary: "Completed after long history",
    });
    expect(freshUpdate.status).toBe("emitted");
    expect(freshUpdate.status === "emitted" && freshUpdate.event.kind === "subagent_summary").toBe(true);

    const status = session.getStatusForGuest(guest.guestId);
    expect(status.subagents).toHaveLength(1);
    const track = status.subagents[0]!;
    expect(track.childId).toBe(rawChildId);
    expect(track.status).toBe("done");

    if (freshUpdate.status === "emitted" && freshUpdate.event.kind === "subagent_summary") {
      // Status tree parentEventId and fresh child event parentEventId MUST match identically!
      expect(track.parentEventId).toBe(freshUpdate.event.payload.parentEventId);
    }

    // Single HMAC suffix (no double-hashing) and zero leaked env literal or email
    expect(track.parentEventId).toMatch(/^parent-\[REDACTED:ENV\]-\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
    expect(track.parentEventId).not.toMatch(/-id[0-9a-f]{8}-id[0-9a-f]{8}/);
    const serialized = JSON.stringify({ status, freshUpdate });
    expect(serialized).not.toContain(dummyEnv);
    expect(serialized).not.toContain(syntheticEmail);
  });
});

describe("Astra re-review round 5: fixed resync latestSeq boundary & O(1) SubagentTracker indexes", () => {
  test("Finding 1: disclosure resync uses statusData.latestSeq as a fixed boundary when events arrive between every page request and keeps revision-verified newer events", async () => {
    const piiEmail = "busy.stream.owner@example.test";
    const initialCount = 1_050; // Requires 3 pages at limit=500 (1..500, 501..1000, 1001..1050+)
    const session = new SharedStreamSession({
      title: `Busy Stream for ${piiEmail}`,
      publisher: { kind: "custom" },
      admissionMode: "auto",
      maxBufferedEvents: 2_500,
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });

    for (let i = 1; i <= initialCount; i += 1) {
      const res = session.ingest(
        i === 1
          ? {
              id: "busy-initial-chat",
              ts: 1_700_000_000_000 + i * 10,
              kind: "message",
              role: "assistant",
              text: `Contact ${piiEmail} for initial details`,
            }
          : {
              id: `busy-init-${i}`,
              ts: 1_700_000_000_000 + i * 10,
              kind: "tool_call",
              toolName: "Read",
              summary: `Initial step ${i}`,
            },
      );
      expect(res.status).toBe("emitted");
    }

    let guestId = "";
    let resyncPageRequests = 0;
    let appendOnEveryPage = false;
    let appendedSeqCounter = 0;
    const appendedEventIds: string[] = [];
    let emitLiveDuringStatus = false;
    let liveSseEventDuringStatus: ProjectedStreamEvent | null = null;
    let liveSseEventDuringFinalPage: ProjectedStreamEvent | null = null;
    let holdFinalPagePromise: Promise<void> | null = null;
    let releaseFinalPage: (() => void) | null = null;
    let finalPageStartedResolve: (() => void) | null = null;
    const finalPageStarted = new Promise<void>((resolve) => {
      finalPageStartedResolve = resolve;
    });

    const { api, getEl, eventSources } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "BusyStreamViewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "synthetic-busy-resync-token",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        const snapshot = session.getStatusForGuest(guestId);
        if (emitLiveDuringStatus) {
          emitLiveDuringStatus = false;
          // Emit a newer authorized event AFTER status snapshot was taken (seq 1051) and deliver it over SSE
          // while /api/stream/status is still in flight.
          const liveRes = session.ingest({
            id: "live-during-status-fetch",
            ts: 1_700_100_000_000,
            kind: "message",
            role: "assistant",
            text: `Live during status for ${piiEmail}`,
          });
          expect(liveRes.status).toBe("emitted");
          if (liveRes.status === "emitted") {
            liveSseEventDuringStatus = liveRes.event;
            eventSources[0]?.emit("stream_event", liveRes.event);
          }
        }
        return {
          ok: true,
          status: 200,
          json: async () => snapshot,
        };
      }
      if (url.startsWith("/api/stream/events")) {
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        if (appendOnEveryPage) {
          resyncPageRequests += 1;
          appendedSeqCounter += 1;
          const appendedId = `between-page-ev-${appendedSeqCounter}`;
          appendedEventIds.push(appendedId);
          // Append a new event BEFORE servicing every page request to simulate a continuously busy stream!
          const extra = session.ingest({
            id: appendedId,
            ts: 1_700_200_000_000 + appendedSeqCounter * 100,
            kind: "message",
            role: "assistant",
            text: `Arrived between pages #${appendedSeqCounter} (${piiEmail})`,
          });
          expect(extra.status).toBe("emitted");
        }
        const events = session.getRecentEventsForGuest(guestId, {
          afterSeq,
          limit,
          direction: "forward",
        });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        if (appendOnEveryPage && resyncPageRequests === 3 && holdFinalPagePromise) {
          finalPageStartedResolve?.();
          await holdFinalPagePromise;
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    // Wait for initial boot to settle cleanly.
    await new Promise((r) => setTimeout(r, 40));
    expect(eventSources).toHaveLength(1);
    const es = eventSources[0]!;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 0,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });
    expect(api.getReceived().length).toBe(initialCount);
    expect(getEl("g-feed").innerHTML).toContain(piiEmail);

    // Host enables redactPii: true (rev 0 -> 1). Enable continuous event appends between EVERY page request!
    session.setDisclosure({ redactPii: true });
    expect(session.getDisclosureRevision()).toBe(1);
    appendOnEveryPage = true;
    emitLiveDuringStatus = true;
    holdFinalPagePromise = new Promise<void>((resolve) => {
      releaseFinalPage = resolve;
    });

    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 1,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    // Wait until page 3 (reaching statusData.latestSeq=1050) is in flight.
    await finalPageStarted;
    expect(getEl("g-feed").innerHTML).toContain("Refreshing view…");

    // While page 3 is in flight, emit an even newer live SSE event (beyond page 3's nextCursor).
    const postPage3 = session.ingest({
      id: "live-during-final-page",
      ts: 1_700_300_000_000,
      kind: "message",
      role: "assistant",
      text: `Live during final page for ${piiEmail}`,
    });
    expect(postPage3.status).toBe("emitted");
    if (postPage3.status === "emitted") {
      liveSseEventDuringFinalPage = postPage3.event;
      es.emit("stream_event", postPage3.event);
    }

    // Release page 3; resync MUST stop at 3 page requests instead of spinning up to 10,000 requests!
    releaseFinalPage!();
    await new Promise((r) => setTimeout(r, 40));

    expect(resyncPageRequests).toBe(3);
    expect(getEl("g-feed").innerHTML).not.toContain("Refreshing view…");
    expect(getEl("g-feed").innerHTML).toContain("REDACTED:EMAIL");
    expect(getEl("g-feed").innerHTML).not.toContain(piiEmail);

    // All initial events + all 3 revision-verified newer events returned on page 3 + live SSE events are preserved!
    const receivedIds = new Set(api.getReceived().map((ev) => ev.id));
    expect(receivedIds.has("busy-initial-chat")).toBe(true);
    expect(receivedIds.has("busy-init-1050")).toBe(true);
    expect(receivedIds.has(liveSseEventDuringStatus!.id)).toBe(true);
    for (const appendedId of appendedEventIds) {
      expect(receivedIds.has(appendedId)).toBe(true);
    }
    expect(receivedIds.has(liveSseEventDuringFinalPage!.id)).toBe(true);
    expect(api.getMaxSeq()).toBe(liveSseEventDuringFinalPage!.seq);
  });

  test("Finding 1b: exact page-boundary latestSeq (500) finishes in 1 page request and merges SSE event delivered during status fetch", async () => {
    const initialCount = 500;
    const session = new SharedStreamSession({
      title: "Exact Boundary Resync",
      publisher: { kind: "custom" },
      admissionMode: "auto",
      maxBufferedEvents: 1_000,
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });

    for (let i = 1; i <= initialCount; i += 1) {
      expect(
        session.ingest({
          id: `exact-init-${i}`,
          ts: 1_700_000_000_000 + i * 10,
          kind: "tool_call",
          toolName: "Read",
          summary: `Exact step ${i}`,
        }).status,
      ).toBe("emitted");
    }

    let guestId = "";
    let resyncPageRequests = 0;
    let trackResync = false;
    let sseEventDuringStatus: ProjectedStreamEvent | null = null;

    const { api, getEl, eventSources } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "BoundaryViewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "synthetic-boundary-token",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        const snapshot = session.getStatusForGuest(guestId);
        if (trackResync) {
          // Event 501 arrives on SSE AFTER status snapshot (latestSeq=500), BEFORE /api/stream/status resolves.
          const liveRes = session.ingest({
            id: "exact-boundary-sse-501",
            ts: 1_700_500_000_000,
            kind: "message",
            role: "assistant",
            text: "Arrived via SSE while status fetch was in flight",
          });
          expect(liveRes.status).toBe("emitted");
          if (liveRes.status === "emitted") {
            sseEventDuringStatus = liveRes.event;
            eventSources[0]?.emit("stream_event", liveRes.event);
          }
        }
        return {
          ok: true,
          status: 200,
          json: async () => snapshot,
        };
      }
      if (url.startsWith("/api/stream/events")) {
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        if (trackResync) resyncPageRequests += 1;
        const events = session.getRecentEventsForGuest(guestId, {
          afterSeq,
          limit,
          direction: "forward",
        });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 30));
    const es = eventSources[0]!;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 0,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    session.setDisclosure({ redactPii: true });
    trackResync = true;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 1,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    await new Promise((r) => setTimeout(r, 30));
    // Page 0 (afterSeq=0&limit=500) returns seq 1..500 (nextCursor=500 >= latestSeq=500) -> 1 request!
    expect(resyncPageRequests).toBe(1);
    expect(getEl("g-feed").innerHTML).not.toContain("Refreshing view…");
    // Event 501 (delivered over SSE during /api/stream/status) MUST NOT be lost!
    expect(api.getReceived().some((ev) => ev.id === sseEventDuringStatus!.id)).toBe(true);
    expect(api.getMaxSeq()).toBe(501);
  });

  test("Finding 2a: SubagentTracker maintains O(1) parent-event and child ID indexes across insertion, remapping, rescrubbing, and collision pruning", () => {
    const tracker = new SubagentTracker();

    const makeSubEvent = (
      seq: number,
      childId: string,
      parentEventId: string,
      parentChildId?: string,
      ts = 1_700_000_000_000 + seq * 1000,
    ): ProjectedStreamEvent => ({
      id: `sub-ev-${seq}`,
      seq,
      ts,
      kind: "subagent_summary",
      payload: {
        childId,
        parentEventId,
        parentChildId,
        title: `Worker ${seq}`,
        status: "running",
        touchedFiles: [],
        logsHidden: true,
      },
      redactions: { count: 0, categories: [] },
    });

    // Insert 2,000 background subagents plus specific tracked parent/child nodes.
    for (let i = 1; i <= 2_000; i += 1) {
      tracker.applyProjectedEvent(
        makeSubEvent(i, `proj-bg-child-${i}`, `proj-bg-parent-${i}`),
        {
          childId: `raw-bg-child-${i}`,
          parentEventId: `raw-bg-parent-${i}`,
        },
      );
    }

    tracker.applyProjectedEvent(
      makeSubEvent(2_001, "proj-alpha-v1", "proj-pe-alpha-v1", "proj-root-v1", 10_000),
      {
        childId: "raw-alpha",
        parentEventId: "raw-pe-alpha",
        parentChildId: "raw-root",
      },
    );
    tracker.applyProjectedEvent(
      makeSubEvent(2_002, "proj-beta-v1", "proj-pe-beta-v1", "proj-root-v1", 20_000),
      {
        childId: "raw-beta",
        parentEventId: "raw-pe-beta",
        parentChildId: "raw-root",
      },
    );

    // Spy on the underlying nodes Map.values() iterator to prove lookups are O(1) with zero linear scans!
    const internalNodes = (tracker as unknown as { nodes: Map<string, unknown> }).nodes;
    const valuesSpy = spyOn(internalNodes, "values");

    try {
      // 1. Direct insertion index lookups (hits and misses) perform 0 scans of nodes.values().
      expect(tracker.getCanonicalRawParentEventId("proj-pe-alpha-v1")).toBe("raw-pe-alpha");
      expect(tracker.getCanonicalRawParentEventId("raw-pe-alpha")).toBe("raw-pe-alpha");
      expect(tracker.getCanonicalRawParentEventId("proj-bg-parent-1999")).toBe("raw-bg-parent-1999");
      expect(tracker.getCanonicalRawParentEventId("unknown-ordinary-event-id")).toBeUndefined();

      expect(tracker.getCanonicalRawChildId("proj-alpha-v1")).toBe("raw-alpha");
      expect(tracker.getCanonicalRawChildId("raw-alpha")).toBe("raw-alpha");
      expect(tracker.getCanonicalRawChildId("proj-root-v1")).toBe("raw-root");
      expect(tracker.getCanonicalRawChildId("raw-root")).toBe("raw-root");
      expect(tracker.getCanonicalRawChildId("unknown-child-id")).toBeUndefined();
      expect(valuesSpy).toHaveBeenCalledTimes(0);

      // 2. remapChildIds updates projected child & parentChild indexes and purges stale pre-remap keys.
      tracker.remapChildIds((rawId) => {
        if (rawId === "raw-alpha") return "proj-alpha-v2";
        if (rawId === "raw-beta") return "proj-beta-v2";
        if (rawId === "raw-root") return "proj-root-v2";
        return rawId.replace(/^raw-/, "proj-v2-");
      });
      valuesSpy.mockClear();

      expect(tracker.getCanonicalRawChildId("proj-alpha-v2")).toBe("raw-alpha");
      expect(tracker.getCanonicalRawChildId("raw-alpha")).toBe("raw-alpha");
      expect(tracker.getCanonicalRawChildId("proj-alpha-v1")).toBeUndefined();
      expect(tracker.getCanonicalRawChildId("proj-root-v2")).toBe("raw-root");
      expect(tracker.getCanonicalRawChildId("raw-root")).toBe("raw-root");
      expect(tracker.getCanonicalRawChildId("proj-root-v1")).toBeUndefined();
      expect(tracker.getCanonicalRawParentEventId("proj-pe-alpha-v1")).toBe("raw-pe-alpha");
      expect(valuesSpy).toHaveBeenCalledTimes(0);

      // 3. rescrub updates projected child/parentChild/parentEvent indexes AND prunes collapsed/evicted nodes.
      // Collapse raw-alpha (updatedAt=10_000) and raw-beta (updatedAt=20_000) into a single merged childId!
      tracker.rescrub(
        (text) => text,
        (rawId) => {
          if (rawId === "raw-alpha" || rawId === "raw-beta") return "proj-merged-v3";
          if (rawId === "raw-root") return "proj-root-v3";
          return rawId.replace(/^raw-/, "proj-v3-");
        },
        (rawEventId) => {
          if (rawEventId === "raw-pe-alpha") return "proj-pe-alpha-v3";
          if (rawEventId === "raw-pe-beta") return "proj-pe-beta-v3";
          return rawEventId.replace(/^raw-/, "proj-v3-");
        },
      );
      valuesSpy.mockClear();

      // Surviving node is raw-beta (newer updatedAt=20_000).
      expect(tracker.getCanonicalRawChildId("proj-merged-v3")).toBe("raw-beta");
      expect(tracker.getCanonicalRawChildId("raw-beta")).toBe("raw-beta");
      expect(tracker.getCanonicalRawChildId("proj-root-v3")).toBe("raw-root");
      expect(tracker.getCanonicalRawChildId("raw-root")).toBe("raw-root");
      expect(tracker.getCanonicalRawParentEventId("proj-pe-beta-v3")).toBe("raw-pe-beta");
      expect(tracker.getCanonicalRawParentEventId("raw-pe-beta")).toBe("raw-pe-beta");

      // Stale pre-rescrub keys and pruned/collapsed raw-alpha keys MUST be removed from indexes!
      expect(tracker.getCanonicalRawChildId("proj-alpha-v2")).toBeUndefined();
      expect(tracker.getCanonicalRawChildId("proj-beta-v2")).toBeUndefined();
      expect(tracker.getCanonicalRawChildId("raw-alpha")).toBeUndefined();
      expect(tracker.getCanonicalRawChildId("proj-root-v2")).toBeUndefined();
      expect(tracker.getCanonicalRawParentEventId("proj-pe-alpha-v1")).toBeUndefined();
      expect(tracker.getCanonicalRawParentEventId("proj-pe-alpha-v3")).toBeUndefined();
      expect(tracker.getCanonicalRawParentEventId("raw-pe-alpha")).toBeUndefined();
      expect(tracker.getCanonicalRawParentEventId("proj-pe-beta-v1")).toBeUndefined();
      expect(valuesSpy).toHaveBeenCalledTimes(0);
    } finally {
      valuesSpy.mockRestore();
    }
  });

  test("Finding 2b: SharedStreamSession ingests thousands of distinct subagents and fresh ordinary events without scanning tracked subagents", () => {
    const dummyEnv = "SYNTH_PERF_ENV_44219";
    const syntheticEmail = "scale.owner@example.test";
    const session = new SharedStreamSession({
      title: "O(1) Subagent Scale Test",
      publisher: { kind: "custom" },
      envLiterals: [dummyEnv],
      admissionMode: "auto",
      maxBufferedEvents: 64,
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });

    const internalSubagents = (
      session as unknown as { subagents: { nodes: Map<string, unknown> } }
    ).subagents;
    const valuesSpy = spyOn(internalSubagents.nodes, "values");

    try {
      const subagentCount = 1_500;
      const ordinaryEventCount = 1_500;

      // 1. Ingest 1,500 distinct subagent events (previously O(N^2) due to registerEventId scanning subagents).
      for (let i = 1; i <= subagentCount; i += 1) {
        const res = session.ingest({
          id: `sub-scale-${i}`,
          ts: 1_700_000_000_000 + i * 10,
          kind: "subagent_event",
          parentEventId: `parent-${dummyEnv}-${syntheticEmail}-${i}`,
          childId: `child-${syntheticEmail}-${i}`,
          title: `Scale Worker ${i}`,
          status: "running",
        });
        expect(res.status).toBe("emitted");
      }

      // 2. Ingest 1,500 fresh ordinary chat & file_change events whose IDs miss eventIdAliasToRaw.
      for (let i = 1; i <= ordinaryEventCount; i += 1) {
        const res = session.ingest(
          i % 2 === 0
            ? {
                id: `ordinary-chat-${i}`,
                ts: 1_700_100_000_000 + i * 10,
                kind: "message",
                role: "assistant",
                text: `Chat message ${i}`,
              }
            : {
                id: `ordinary-file-${i}`,
                ts: 1_700_100_000_000 + i * 10,
                kind: "file_change",
                filePath: `src/file-${i % 10}.ts`,
                changeType: "modify",
                diffSummary: `Update ${i}`,
              },
        );
        expect(res.status).toBe("emitted");
      }

      // Zero linear scans of tracked subagents across all 3,000 ingests!
      expect(valuesSpy).toHaveBeenCalledTimes(0);

      // 3. Toggle redactPii ON (rescrub) and OFF (remapChildIds) and verify O(1) ingest + canonical IDs persist!
      session.setDisclosure({ redactPii: true });
      valuesSpy.mockClear();

      // Update an old subagent whose parentEventId was evicted from eventIdAliasToRaw (>1,024 entries ago).
      const updateOn = session.ingest({
        id: "sub-scale-1-update-on",
        ts: 1_700_200_000_000,
        kind: "subagent_event",
        parentEventId: `parent-${dummyEnv}-${syntheticEmail}-1`,
        childId: `child-${syntheticEmail}-1`,
        title: "Scale Worker 1",
        status: "done",
        summary: "Finished under redactPii=true",
      });
      expect(updateOn.status).toBe("emitted");
      expect(valuesSpy).toHaveBeenCalledTimes(0);

      const guest = session.knock({ guestName: "ScaleViewer" });
      const statusOn = session.getStatusForGuest(guest.guestId);
      const trackOn = statusOn.subagents.find((s) => s.title === "Scale Worker 1");
      expect(trackOn).toBeDefined();
      expect(trackOn!.status).toBe("done");
      if (updateOn.status === "emitted" && updateOn.event.kind === "subagent_summary") {
        expect(trackOn!.parentEventId).toBe(updateOn.event.payload.parentEventId);
        expect(trackOn!.childId).toBe(updateOn.event.payload.childId);
      }
      expect(trackOn!.parentEventId).not.toContain(dummyEnv);
      expect(trackOn!.parentEventId).not.toContain(syntheticEmail);

      // Toggle redactPii OFF (remapChildIds) and ingest fresh ordinary events with 0 scans!
      session.setDisclosure({ redactPii: false });
      valuesSpy.mockClear();
      for (let i = 1; i <= 50; i += 1) {
        expect(
          session.ingest({
            id: `post-toggle-ordinary-${i}`,
            ts: 1_700_300_000_000 + i * 10,
            kind: "message",
            role: "assistant",
            text: `Post-toggle message ${i}`,
          }).status,
        ).toBe("emitted");
      }
      expect(valuesSpy).toHaveBeenCalledTimes(0);
    } finally {
      valuesSpy.mockRestore();
    }
  });
});

describe("Astra re-review round 6: live-buffer merge when retention window advances during resync", () => {
  test("preserves revision-verified buffered SSE event 11 when status.latestSeq=10, buffered SSE=11..13, and 2-event backlog returns [12, 13]", async () => {
    const piiEmail = "retention.window.owner@example.test";
    const session = new SharedStreamSession({
      title: `Retention Resync for ${piiEmail}`,
      publisher: { kind: "custom" },
      admissionMode: "auto",
      maxBufferedEvents: 2,
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });

    for (let i = 1; i <= 10; i += 1) {
      const res = session.ingest({
        id: `ret-init-${i}`,
        ts: 1_700_000_000_000 + i * 100,
        kind: "message",
        role: "assistant",
        text: `Initial message #${i} for ${piiEmail}`,
      });
      expect(res.status).toBe("emitted");
    }

    let guestId = "";
    let triggerRetentionAdvance = false;
    let resyncStatusLatestSeq: number | null = null;
    let resyncBacklogSeqs: number[] = [];

    const { api, getEl, eventSources } = createGuestUiHarness(async (url) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "RetentionViewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "synthetic-retention-resync-token",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        const snapshot = session.getStatusForGuest(guestId);
        if (triggerRetentionAdvance) {
          triggerRetentionAdvance = false;
          resyncStatusLatestSeq = snapshot.latestSeq;
          // After status snapshot (latestSeq=10) is captured under rev=1, ingest 3 new events
          // (seqs 11, 12, 13) and deliver them over SSE into the resync live buffer.
          // With maxBufferedEvents=2, the server's backlog window advances to [12, 13], evicting 11.
          const labels = ["Buffered event eleven", "Buffered event twelve", "Buffered event thirteen"];
          for (let offset = 0; offset < labels.length; offset += 1) {
            const seqNum = 11 + offset;
            const liveRes = session.ingest({
              id: `ret-ev-${seqNum}`,
              ts: 1_700_100_000_000 + seqNum * 100,
              kind: "message",
              role: "assistant",
              text: `${labels[offset]} for ${piiEmail}`,
            });
            expect(liveRes.status).toBe("emitted");
            if (liveRes.status === "emitted") {
              expect(liveRes.event.seq).toBe(seqNum);
              eventSources[0]?.emit("stream_event", liveRes.event);
            }
          }
        }
        return {
          ok: true,
          status: 200,
          json: async () => snapshot,
        };
      }
      if (url.startsWith("/api/stream/events")) {
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        const events = session.getRecentEventsForGuest(guestId, {
          afterSeq,
          limit,
          direction: "forward",
        });
        if (resyncStatusLatestSeq !== null) {
          resyncBacklogSeqs = events.map((ev) => ev.seq);
        }
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    // Wait for initial boot to settle.
    await new Promise((r) => setTimeout(r, 40));
    expect(eventSources).toHaveLength(1);
    const es = eventSources[0]!;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 0,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });
    expect(api.getReceived().map((ev) => ev.seq)).toEqual([9, 10]);
    expect(api.getMaxSeq()).toBe(10);

    // Host toggles redactPii ON (rev 0 -> 1); trigger resync while retention window advances past seq 11.
    session.setDisclosure({ redactPii: true });
    expect(session.getDisclosureRevision()).toBe(1);
    triggerRetentionAdvance = true;

    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 1,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    await new Promise((r) => setTimeout(r, 40));

    // Confirm we actually reproduced the exact failing setup: status.latestSeq=10, backlog=[12, 13].
    expect(resyncStatusLatestSeq).toBe(10);
    expect(resyncBacklogSeqs).toEqual([12, 13]);

    // Event 11 MUST be preserved in order alongside 12 and 13, with zero duplicates!
    const finalReceived = api.getReceived();
    expect(finalReceived.map((ev) => ev.seq)).toEqual([11, 12, 13]);
    expect(finalReceived.map((ev) => ev.id)).toEqual(["ret-ev-11", "ret-ev-12", "ret-ev-13"]);
    expect(api.getMaxSeq()).toBe(13);

    const feedHtml = getEl("g-feed").innerHTML;
    expect(feedHtml).not.toContain("Refreshing view…");
    expect(feedHtml).not.toContain(piiEmail);
    expect(feedHtml).toContain("REDACTED:EMAIL");

    const idx11 = feedHtml.indexOf("Buffered event eleven");
    const idx12 = feedHtml.indexOf("Buffered event twelve");
    const idx13 = feedHtml.indexOf("Buffered event thirteen");
    expect(idx11).toBeGreaterThan(-1);
    expect(idx12).toBeGreaterThan(idx11);
    expect(idx13).toBeGreaterThan(idx12);

    // Ensure no duplicate rendering of overlapping events 12 and 13 (or 11).
    expect(feedHtml.split("Buffered event eleven").length - 1).toBe(1);
    expect(feedHtml.split("Buffered event twelve").length - 1).toBe(1);
    expect(feedHtml.split("Buffered event thirteen").length - 1).toBe(1);
  });
});

describe("Astra re-review round 7: bounded resync live buffer, fetch abort timeouts, and bounded subagent alias retention", () => {
  test("Finding 1a: stalled status fetch bounds resync live buffer by event count, times out cleanly via AbortController, and recovers fresh authorized snapshot", async () => {
    const piiEmail = "stalled.count.owner@example.test";
    const session = new SharedStreamSession({
      title: `Stalled Resync for ${piiEmail}`,
      publisher: { kind: "custom" },
      admissionMode: "auto",
      maxBufferedEvents: 20,
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });

    expect(
      session.ingest({
        id: "stalled-init-1",
        ts: 1_700_000_001_000,
        kind: "message",
        role: "assistant",
        text: `Initial unredacted message for ${piiEmail}`,
      }).status,
    ).toBe("emitted");

    let guestId = "";
    let stallNextStatus = false;
    let stalledStatusSignal: AbortSignal | undefined;
    let stalledStatusCount = 0;

    const { api, getEl, eventSources, timers } = createGuestUiHarness(async (url, opts) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "StalledStatusViewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "synthetic-stalled-status-token",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        if (stallNextStatus) {
          stallNextStatus = false;
          stalledStatusCount += 1;
          stalledStatusSignal = opts?.signal ?? undefined;
          return await new Promise<never>((_resolve, reject) => {
            if (opts?.signal) {
              if (opts.signal.aborted) {
                reject(new Error("aborted"));
                return;
              }
              opts.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
            }
          });
        }
        return {
          ok: true,
          status: 200,
          json: async () => session.getStatusForGuest(guestId),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        const events = session.getRecentEventsForGuest(guestId, {
          afterSeq,
          limit,
          direction: "forward",
        });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 30));
    expect(eventSources).toHaveLength(1);
    const es = eventSources[0]!;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 0,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });
    expect(getEl("g-feed").innerHTML).toContain(piiEmail);

    const { maxEvents, maxBytes, fetchTimeoutMs } = api.getResyncLimits();
    expect(maxEvents).toBeGreaterThan(0);
    expect(maxBytes).toBeGreaterThan(0);
    expect(fetchTimeoutMs).toBeGreaterThan(0);

    // Toggle redactPii ON and stall /api/stream/status indefinitely.
    session.setDisclosure({ redactPii: true });
    stallNextStatus = true;

    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 1,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    // Fail-closed immediately while /api/stream/status is pending.
    expect(stalledStatusCount).toBe(1);
    expect(stalledStatusSignal).toBeDefined();
    expect(stalledStatusSignal!.aborted).toBe(false);
    expect(getEl("g-feed").innerHTML).toContain("Refreshing view…");
    expect(getEl("g-feed").innerHTML).not.toContain(piiEmail);

    const liveBuf = api.getActiveResyncLiveBuffer();
    expect(liveBuf).not.toBeNull();

    // Flood SSE with more events than maxEvents while /api/stream/status remains stalled.
    let peakCount = 0;
    let peakBytes = 0;
    const totalFlood = maxEvents + 250;
    for (let i = 1; i <= totalFlood; i += 1) {
      es.emit("stream_event", {
        id: `flood-small-${i}`,
        seq: 1 + i,
        ts: 1_700_000_010_000 + i,
        kind: "activity",
        payload: {
          toolName: "Read",
          summary: `Flood step ${i}`,
          suppressedFields: [],
        },
        redactions: { count: 0, categories: [] },
      });
      expect(liveBuf!.items.length).toBeLessThanOrEqual(maxEvents);
      expect(liveBuf!.bytes).toBeLessThanOrEqual(maxBytes);
      if (liveBuf!.items.length > peakCount) peakCount = liveBuf!.items.length;
      if (liveBuf!.bytes > peakBytes) peakBytes = liveBuf!.bytes;
    }

    // Buffer reached cap, marked overflowed, and dropped buffered items instead of growing unbounded.
    expect(peakCount).toBeLessThanOrEqual(maxEvents);
    expect(peakBytes).toBeLessThanOrEqual(maxBytes);
    expect(liveBuf!.overflowed).toBe(true);
    expect(liveBuf!.items.length).toBe(0);
    expect(liveBuf!.bytes).toBe(0);

    // Stalled status fetch has an active timeout timer; firing it aborts the fetch cleanly.
    expect(timers.getPendingTimeouts().some((t) => t.ms === fetchTimeoutMs)).toBe(true);
    expect(timers.runMatchingTimeout((ms) => ms === fetchTimeoutMs)).toBe(true);
    await new Promise((r) => setTimeout(r, 25));

    expect(stalledStatusSignal!.aborted).toBe(true);
    expect(api.getActiveResyncLiveBuffer()).toBeNull();
    expect(getEl("g-feed").innerHTML).toContain("Refreshing view…");
    expect(timers.getPendingTimeouts().some((t) => t.ms === 300)).toBe(true);

    // Server ingests a fresh post-redaction event and is now responsive; fire retry to recover!
    const recoveryIngest = session.ingest({
      id: "stalled-recovery-fresh",
      ts: 1_700_001_000_000,
      kind: "message",
      role: "assistant",
      text: `Fresh recovered snapshot for ${piiEmail}`,
    });
    expect(recoveryIngest.status).toBe("emitted");

    expect(timers.runMatchingTimeout((ms) => ms === 300)).toBe(true);
    await new Promise((r) => setTimeout(r, 30));

    expect(getEl("g-feed").innerHTML).not.toContain("Refreshing view…");
    expect(getEl("g-feed").innerHTML).not.toContain(piiEmail);
    expect(getEl("g-feed").innerHTML).toContain("REDACTED:EMAIL");
    expect(getEl("g-feed").innerHTML).toContain("Fresh recovered snapshot");
    expect(api.getReceived().map((ev) => ev.id)).toEqual([
      "stalled-init-1",
      "stalled-recovery-fresh",
    ]);
  });

  test("Finding 1b: large SSE payloads enforce byte cap and trigger fresh snapshot recovery; stalled backlog fetch aborts on timeout", async () => {
    const piiEmail = "stalled.bytes.owner@example.test";
    const session = new SharedStreamSession({
      title: `Byte Cap Resync for ${piiEmail}`,
      publisher: { kind: "custom" },
      admissionMode: "auto",
      maxBufferedEvents: 20,
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });

    expect(
      session.ingest({
        id: "byte-init-1",
        ts: 1_700_000_001_000,
        kind: "message",
        role: "assistant",
        text: `Byte cap baseline for ${piiEmail}`,
      }).status,
    ).toBe("emitted");

    let guestId = "";
    let holdStatusPromise: Promise<void> | null = null;
    let releaseStatus: (() => void) | null = null;
    let eventsRequestsDuringOverflow = 0;
    let trackOverflowEvents = false;
    let stallNextEvents = false;
    let stalledEventsSignal: AbortSignal | undefined;

    const { api, getEl, eventSources, timers } = createGuestUiHarness(async (url, opts) => {
      if (url === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (url === "/api/knock") {
        const guest = session.knock({ guestName: "ByteCapViewer" });
        guestId = guest.guestId;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            guestId: guest.guestId,
            guestToken: "synthetic-byte-cap-token",
            state: guest.state,
          }),
        };
      }
      if (url === "/api/stream/status") {
        if (holdStatusPromise) {
          const pending = holdStatusPromise;
          holdStatusPromise = null;
          await pending;
        }
        return {
          ok: true,
          status: 200,
          json: async () => session.getStatusForGuest(guestId),
        };
      }
      if (url.startsWith("/api/stream/events")) {
        if (trackOverflowEvents) eventsRequestsDuringOverflow += 1;
        if (stallNextEvents) {
          stallNextEvents = false;
          stalledEventsSignal = opts?.signal ?? undefined;
          return await new Promise<never>((_resolve, reject) => {
            if (opts?.signal) {
              if (opts.signal.aborted) {
                reject(new Error("aborted"));
                return;
              }
              opts.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
            }
          });
        }
        const parsed = new URL(url, "https://guest.example.test");
        const afterSeq = Number(parsed.searchParams.get("afterSeq") ?? "0") || 0;
        const limit = Number(parsed.searchParams.get("limit") ?? "500") || 500;
        const events = session.getRecentEventsForGuest(guestId, {
          afterSeq,
          limit,
          direction: "forward",
        });
        const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events,
            nextCursor,
            disclosureLevel: session.getStream().disclosure.level,
            disclosureRevision: session.getDisclosureRevision(),
            allowedGuestViews: ["all", "chat_only", "activity_only"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    await new Promise((r) => setTimeout(r, 30));
    const es = eventSources[0]!;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 0,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    const { maxEvents, maxBytes, fetchTimeoutMs } = api.getResyncLimits();

    // Part A: Hold /api/stream/status open while delivering ~64 KiB JSON SSE events (far fewer than maxEvents)
    // to exceed maxBytes, then resolve status 200 BEFORE timing out.
    session.setDisclosure({ redactPii: true });
    holdStatusPromise = new Promise<void>((resolve) => {
      releaseStatus = resolve;
    });
    trackOverflowEvents = true;
    eventsRequestsDuringOverflow = 0;

    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 1,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    const liveBuf = api.getActiveResyncLiveBuffer();
    expect(liveBuf).not.toBeNull();

    const largeChunk = "X".repeat(64 * 1024);
    for (let i = 1; i <= 25; i += 1) {
      es.emit("stream_event", {
        id: `large-sse-${i}`,
        seq: 1 + i,
        ts: 1_700_000_020_000 + i,
        kind: "chat",
        payload: {
          role: "assistant",
          speaker: { name: "Bot", kind: "agent" },
          text: `${largeChunk}-${i}`,
        },
        redactions: { count: 0, categories: [] },
      });
      expect(liveBuf!.items.length).toBeLessThan(maxEvents);
      expect(liveBuf!.bytes).toBeLessThanOrEqual(maxBytes);
    }
    expect(liveBuf!.overflowed).toBe(true);
    expect(liveBuf!.items.length).toBe(0);
    expect(liveBuf!.bytes).toBe(0);

    // Resolve the slow status fetch BEFORE timeout: because liveBuf overflowed, it MUST NOT commit an
    // incomplete snapshot and must instead schedule a fresh authorized resync retry!
    releaseStatus!();
    await new Promise((r) => setTimeout(r, 25));

    expect(eventsRequestsDuringOverflow).toBe(0);
    expect(getEl("g-feed").innerHTML).toContain("Refreshing view…");
    expect(timers.getPendingTimeouts().some((t) => t.ms === 300)).toBe(true);

    // Add a fresh authorized event on the server, fire retry -> fresh snapshot succeeds cleanly!
    trackOverflowEvents = false;
    expect(
      session.ingest({
        id: "byte-after-overflow",
        ts: 1_700_000_050_000,
        kind: "message",
        role: "assistant",
        text: `Recovered after byte overflow for ${piiEmail}`,
      }).status,
    ).toBe("emitted");

    expect(timers.runMatchingTimeout((ms) => ms === 300)).toBe(true);
    await new Promise((r) => setTimeout(r, 30));

    expect(getEl("g-feed").innerHTML).not.toContain("Refreshing view…");
    expect(getEl("g-feed").innerHTML).not.toContain(piiEmail);
    expect(api.getReceived().map((ev) => ev.id)).toEqual(["byte-init-1", "byte-after-overflow"]);

    // Part B: Status returns 200 quickly, then /api/stream/events stalls -> AbortController timeout aborts it
    // cleanly and retry recovers fresh authorized snapshot.
    session.setDisclosure({ includeSubagentLogs: true });
    stallNextEvents = true;
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: session.getDisclosureRevision(),
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });
    await new Promise((r) => setTimeout(r, 20));

    expect(stalledEventsSignal).toBeDefined();
    expect(stalledEventsSignal!.aborted).toBe(false);
    expect(timers.getPendingTimeouts().some((t) => t.ms === fetchTimeoutMs)).toBe(true);

    expect(timers.runMatchingTimeout((ms) => ms === fetchTimeoutMs)).toBe(true);
    await new Promise((r) => setTimeout(r, 25));

    expect(stalledEventsSignal!.aborted).toBe(true);
    expect(getEl("g-feed").innerHTML).toContain("Refreshing view…");
    expect(timers.getPendingTimeouts().some((t) => t.ms === 300)).toBe(true);

    expect(timers.runMatchingTimeout((ms) => ms === 300)).toBe(true);
    await new Promise((r) => setTimeout(r, 30));

    expect(getEl("g-feed").innerHTML).not.toContain("Refreshing view…");
    expect(api.getReceived().map((ev) => ev.id)).toEqual(["byte-init-1", "byte-after-overflow"]);
  });

  test("Finding 2: repeated updates to one tracked child with changing parentChildId values prune obsolete subagent aliases and keep map bounded", () => {
    const historyLimit = 5;
    const session = new SharedStreamSession({
      title: "Bounded Subagent Alias Retention",
      publisher: { kind: "custom" },
      admissionMode: "auto",
      maxBufferedEvents: historyLimit,
      envLiterals: ["SYNTH_SUB_ENV_7741"],
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: true },
    });

    const internal = session as unknown as {
      subagentAliasToRaw: Map<string, string>;
      retainedEventSubagentRefCounts: Map<string, number>;
      subagents: { nodes: Map<string, unknown> };
    };

    const rawChildId = "single-child-owner@example.test";
    const rawOriginParentId = "parent-origin-0@example.test";
    const rawExpandedOnlyId = "expanded-only-worker@example.test";

    // Expand an independent subagent not yet in history to confirm active expansion aliases are kept until collapse.
    const expandedList = session.expandSubagent(rawExpandedOnlyId);
    expect(expandedList).toHaveLength(1);
    const projectedExpandedOnlyId = expandedList[0]!;
    expect(internal.subagentAliasToRaw.get(projectedExpandedOnlyId)).toBe(rawExpandedOnlyId);

    const valuesSpy = spyOn(internal.subagents.nodes, "values");
    const projectedParentIds: string[] = [];

    try {
      // Event 1 establishes the single tracked child and its original parentChildId.
      const first = session.ingest({
        id: "sub-churn-0",
        ts: 1_700_000_000_000,
        kind: "subagent_event",
        parentEventId: "pe-0",
        childId: rawChildId,
        parentChildId: rawOriginParentId,
        title: "Single Tracked Child",
        status: "running",
      });
      expect(first.status).toBe("emitted");
      if (first.status !== "emitted" || first.event.kind !== "subagent_summary") {
        throw new Error("Expected emitted subagent_summary");
      }
      const projectedChildId = first.event.payload.childId;
      const projectedOriginParentId = first.event.payload.parentChildId!;
      projectedParentIds.push(projectedOriginParentId);

      // Send 300 subsequent updates to the EXACT SAME child with distinct changing parentChildId values.
      for (let i = 1; i <= 300; i += 1) {
        const res = session.ingest({
          id: `sub-churn-${i}`,
          ts: 1_700_000_000_000 + i * 100,
          kind: "subagent_event",
          parentEventId: `pe-${i}`,
          childId: rawChildId,
          parentChildId: `parent-churn-${i}@example.test`,
          title: `Single Tracked Child #${i}`,
          status: "running",
        });
        expect(res.status).toBe("emitted");
        if (res.status !== "emitted" || res.event.kind !== "subagent_summary") {
          throw new Error("Expected emitted subagent_summary");
        }
        projectedParentIds.push(res.event.payload.parentChildId!);
        // Alias map stays strictly bounded on every single ingest:
        // at most 1 tracked child + 1 original parent + historyLimit retained parents + 1 expanded subagent.
        expect(internal.subagentAliasToRaw.size).toBeLessThanOrEqual(historyLimit + 3);
      }

      // O(1) ingest invariant preserved: zero linear scans of tracked subagents.
      expect(valuesSpy).toHaveBeenCalledTimes(0);

      // Only 1 tracked child exists in SubagentTracker, preserving its original parentChildId.
      const tracked = session.getHostPreviewStatus().subagents;
      expect(tracked).toHaveLength(1);
      expect(tracked[0]!.childId).toBe(projectedChildId);
      expect(tracked[0]!.parentChildId).toBe(projectedOriginParentId);

      // Exact live alias set: tracked child + original parent + 5 retained events (296..300) + 1 expanded = 8.
      expect(internal.subagentAliasToRaw.size).toBe(historyLimit + 3);
      expect(internal.subagentAliasToRaw.get(projectedChildId)).toBe(rawChildId);
      expect(internal.subagentAliasToRaw.get(projectedOriginParentId)).toBe(rawOriginParentId);
      expect(internal.subagentAliasToRaw.get(projectedExpandedOnlyId)).toBe(rawExpandedOnlyId);
      for (let i = 296; i <= 300; i += 1) {
        expect(internal.subagentAliasToRaw.get(projectedParentIds[i]!)).toBe(
          `parent-churn-${i}@example.test`,
        );
      }

      // Obsolete parent aliases (events 1..295, aged out of history and not in SubagentTracker) MUST be released!
      for (let i = 1; i <= 295; i += 1) {
        expect(internal.subagentAliasToRaw.has(projectedParentIds[i]!)).toBe(false);
      }

      // Re-encountering a previously pruned parentChildId deterministically produces the exact same alias.
      const reEncounter = session.ingest({
        id: "sub-churn-reencounter-10",
        ts: 1_700_000_100_000,
        kind: "subagent_event",
        parentEventId: "pe-re-10",
        childId: rawChildId,
        parentChildId: "parent-churn-10@example.test",
        title: "Single Tracked Child Re-encounter",
        status: "running",
      });
      expect(reEncounter.status).toBe("emitted");
      if (reEncounter.status !== "emitted" || reEncounter.event.kind !== "subagent_summary") {
        throw new Error("Expected emitted subagent_summary");
      }
      expect(reEncounter.event.payload.parentChildId).toBe(projectedParentIds[10]);
      // Event 296 was evicted as reEncounter entered; its alias is released while 10 is now retained.
      expect(internal.subagentAliasToRaw.has(projectedParentIds[296]!)).toBe(false);
      expect(internal.subagentAliasToRaw.get(projectedParentIds[10]!)).toBe(
        "parent-churn-10@example.test",
      );
      expect(internal.subagentAliasToRaw.size).toBe(historyLimit + 3);

      // Collapsing the expanded-only subagent immediately releases its alias.
      session.collapseSubagent(rawExpandedOnlyId);
      expect(internal.subagentAliasToRaw.has(projectedExpandedOnlyId)).toBe(false);
      expect(internal.subagentAliasToRaw.size).toBe(historyLimit + 2);

      // Toggling redactPii OFF restores canonical raw IDs for tracked child, original parent, and retained events,
      // and releases all obsolete redacted aliases.
      session.setDisclosure({ redactPii: false });
      const trackedOff = session.getHostPreviewStatus().subagents;
      expect(trackedOff).toHaveLength(1);
      expect(trackedOff[0]!.childId).toBe(rawChildId);
      expect(trackedOff[0]!.parentChildId).toBe(rawOriginParentId);
      const retainedOff = session.getHostPreviewEvents();
      expect(retainedOff).toHaveLength(historyLimit);
      expect(
        retainedOff.map((e) => (e.kind === "subagent_summary" ? e.payload.parentChildId : undefined)),
      ).toEqual([
        "parent-churn-297@example.test",
        "parent-churn-298@example.test",
        "parent-churn-299@example.test",
        "parent-churn-300@example.test",
        "parent-churn-10@example.test",
      ]);
      expect(internal.subagentAliasToRaw.size).toBe(0);

      // Toggling redactPii back ON re-establishes identical projected IDs with strictly bounded map size.
      session.setDisclosure({ redactPii: true });
      const trackedBackOn = session.getHostPreviewStatus().subagents;
      expect(trackedBackOn[0]!.childId).toBe(projectedChildId);
      expect(trackedBackOn[0]!.parentChildId).toBe(projectedOriginParentId);
      expect(internal.subagentAliasToRaw.size).toBe(historyLimit + 2);
    } finally {
      valuesSpy.mockRestore();
    }

    // Plain (unredacted) changing parentChildId values also never accumulate in subagentAliasToRaw.
    const plainSession = new SharedStreamSession({
      publisher: { kind: "custom" },
      maxBufferedEvents: 4,
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", redactPii: false },
    });
    const plainInternal = plainSession as unknown as { subagentAliasToRaw: Map<string, string> };
    for (let i = 0; i < 100; i += 1) {
      expect(
        plainSession.ingest({
          id: `plain-sub-${i}`,
          ts: 1_700_000_000_000 + i * 10,
          kind: "subagent_event",
          parentEventId: `plain-pe-${i}`,
          childId: "plain-child-1",
          parentChildId: `plain-parent-${i}`,
          title: `Plain Worker #${i}`,
          status: "running",
        }).status,
      ).toBe("emitted");
    }
    expect(plainInternal.subagentAliasToRaw.size).toBe(0);
  });
});
