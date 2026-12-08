import { describe, expect, test } from "bun:test";
import type { RawAgentEvent } from "../src/core/model.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";

// Tiny 1x1 transparent PNG (synthetic test fixture)
const DUMMY_PNG_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=";

describe("Bot-style hosts: historical slicing, multi-speaker, per-subagent expand, and 3-tier image policy", () => {
  test("slices persistent bot channel history via last_n, since_event, and time_window (not limited to from_now)", () => {
    const history: RawAgentEvent[] = [
      {
        id: "m1",
        ts: 1_000,
        kind: "message",
        role: "user",
        speaker: { name: "Owner", kind: "human" },
        text: "Earlier casual chat in #random",
        context: { channelId: "ch-random" },
      },
      {
        id: "m2",
        ts: 2_000,
        kind: "message",
        role: "user",
        speaker: { name: "Owner", kind: "human" },
        text: "Let's design the live share protocol",
        context: { channelId: "ch-dev", threadId: "th-1" },
      },
      {
        id: "m3",
        ts: 3_000,
        kind: "message",
        role: "assistant",
        speaker: { name: "MuseBot", kind: "bot" },
        text: "Proposed scoped streams + speaker metadata",
        context: { channelId: "ch-dev", threadId: "th-1" },
      },
      {
        id: "m4",
        ts: 4_000,
        kind: "message",
        role: "assistant",
        speaker: { name: "HelperBot", kind: "bot" },
        text: "Checked schema compatibility with MCP",
        context: { channelId: "ch-dev", threadId: "th-1" },
      },
    ];

    // 1. last_n + channelId filter (shares the recent 2 messages in #ch-dev)
    const lastNSession = new SharedStreamSession({
      publisher: { kind: "bot", sessionId: "ch-dev" },
      scope: {
        kind: "channel",
        cutoff: { mode: "last_n", count: 2 },
        filter: { channelId: "ch-dev" },
      },
      admissionMode: "auto",
    });
    lastNSession.ingestBatch(history);
    const lastNEvents = lastNSession.getHostPreviewEvents();
    expect(lastNEvents.map((e) => e.id)).toEqual(["m3", "m4"]);
    if (lastNEvents[0]?.kind === "chat" && lastNEvents[1]?.kind === "chat") {
      expect(lastNEvents[0].payload.speaker.name).toBe("MuseBot");
      expect(lastNEvents[1].payload.speaker.name).toBe("HelperBot");
    }

    // 2. since_event cutoff ("from this point in the conversation onward")
    const sinceSession = new SharedStreamSession({
      publisher: { kind: "bot" },
      scope: {
        kind: "channel",
        cutoff: { mode: "since_event", eventId: "m2" },
        filter: { threadId: "th-1" },
      },
      admissionMode: "auto",
    });
    sinceSession.ingestBatch(history);
    expect(sinceSession.getHostPreviewEvents().map((e) => e.id)).toEqual(["m2", "m3", "m4"]);

    // 3. time_window cutoff
    const windowSession = new SharedStreamSession({
      publisher: { kind: "bot" },
      scope: {
        kind: "channel",
        cutoff: { mode: "time_window", sinceTs: 2_500, untilTs: 3_500 },
      },
      admissionMode: "auto",
    });
    windowSession.ingestBatch(history);
    expect(windowSession.getHostPreviewEvents().map((e) => e.id)).toEqual(["m3"]);
  });

  test("supports selective per-subagent track expansion while keeping other subagents collapsed", () => {
    const session = new SharedStreamSession({
      publisher: { kind: "bot" },
      scope: { kind: "session", cutoff: { mode: "all" } },
    });

    // Expand only sub-design, leave sub-private collapsed
    session.expandSubagent("sub-design");

    const r1 = session.ingest({
      id: "s1",
      ts: 100,
      kind: "subagent_event",
      parentEventId: "root",
      childId: "sub-design",
      title: "Design Reviewer",
      status: "done",
      summary: "Reviewed layout",
      rawTranscript: "Detailed layout feedback with Bearer DummySubSecret999",
    });
    const r2 = session.ingest({
      id: "s2",
      ts: 101,
      kind: "subagent_event",
      parentEventId: "root",
      childId: "sub-private",
      title: "Background Repo Check",
      status: "done",
      summary: "All good",
      rawTranscript: "Must stay collapsed",
    });

    expect(r1.status).toBe("emitted");
    expect(r2.status).toBe("emitted");
    if (r1.status === "emitted" && r1.event.kind === "subagent_summary") {
      expect(r1.event.payload.logsHidden).toBe(false);
      expect(r1.event.payload.transcript).toBe(
        "Detailed layout feedback with Bearer [REDACTED:BEARER]",
      );
    }
    if (r2.status === "emitted" && r2.event.kind === "subagent_summary") {
      expect(r2.event.payload.logsHidden).toBe(true);
      expect(r2.event.payload.transcript).toBeUndefined();
    }
  });

  test("enforces 3-tier image/attachment policy (summary_only -> per_item_approve -> revoke & stop wipe)", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "bot" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      disclosure: { attachmentPolicy: "summary_only" },
    });

    session.ingest({
      id: "img-msg",
      ts: Date.now(),
      kind: "message",
      role: "user",
      speaker: { name: "Owner", kind: "human" },
      text: "Check this button screenshot",
      attachments: [
        {
          id: "att-1",
          name: "button-ui.png",
          mimeType: "image/png",
          kind: "image",
          summary: "Host dock toggle screenshot",
          dataBase64: DUMMY_PNG_BASE64,
        },
        {
          id: "att-secret",
          name: ".env.local",
          mimeType: "text/plain",
          kind: "file",
          summary: "Should be blocked completely",
          dataBase64: Buffer.from("SECRET=12345").toString("base64"),
        },
      ],
    });

    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();
    const hostHeaders = {
      Authorization: `Bearer ${sidecar.hostToken}`,
      "Content-Type": "application/json",
    };

    try {
      const knock = (await (
        await fetch(`${localUrl}/api/knock`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestName: "Teammate" }),
        })
      ).json()) as { guestToken: string };
      const guestHeaders = { Authorization: `Bearer ${knock.guestToken}` };

      // 1. Default summary_only: .env.local dropped completely; button-ui.png has summary only, bytes 403
      const events1 = (await (
        await fetch(`${localUrl}/api/stream/events`, { headers: guestHeaders })
      ).json()) as { events: Array<{ payload: { attachments?: Array<{ id: string; shared: boolean; url?: string }> } }> };
      const atts1 = events1.events[0]!.payload.attachments ?? [];
      expect(atts1).toHaveLength(1);
      const key = atts1[0]!.id;
      expect(atts1[0]!.shared).toBe(false);
      expect(atts1[0]!.url).toBeUndefined();

      const blockedImg = await fetch(`${localUrl}/api/stream/attachments/${key}`, {
        headers: guestHeaders,
      });
      expect(blockedImg.status).toBe(403);

      const missing = await fetch(`${localUrl}/api/host/attachments/unknown/approve`, {
        method: "POST", headers: hostHeaders, body: "{}",
      });
      expect(missing.status).toBe(404);
      expect(await missing.json()).toEqual({ error: "Attachment unavailable" });

      // 2. Host approves single image -> guest can fetch PNG bytes ephemerally
      const approveImg = await fetch(`${localUrl}/api/host/attachments/${key}/approve`, {
        method: "POST",
        headers: hostHeaders,
        body: "{}",
      });
      expect(approveImg.status).toBe(200);

      const allowedImg = await fetch(`${localUrl}/api/stream/attachments/${key}`, {
        headers: guestHeaders,
      });
      expect(allowedImg.status).toBe(200);
      expect(allowedImg.headers.get("content-type")).toBe("image/png");

      // Markdown context now includes attachment URL
      const md = await (await fetch(`${localUrl}/context.md`, { headers: guestHeaders })).text();
      expect(md).toContain("button-ui.png");
      expect(md).toContain(`/api/stream/attachments/${key}`);
      expect(md).not.toContain(".env.local");

      // 3. Host revokes single image -> immediately 403 again
      await fetch(`${localUrl}/api/host/attachments/${key}/revoke`, {
        method: "POST",
        headers: hostHeaders,
        body: "{}",
      });
      const revokedImg = await fetch(`${localUrl}/api/stream/attachments/${key}`, {
        headers: guestHeaders,
      });
      expect(revokedImg.status).toBe(403);

      // 4. Stop wipes ephemeral attachment store completely
      await fetch(`${localUrl}/api/host/stop`, { method: "POST", headers: hostHeaders, body: "{}" });
      expect(session.getAttachmentForHost(key)).toBeUndefined();
    } finally {
      await sidecar.close();
    }
  });
});
