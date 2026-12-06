import { expect, test } from "bun:test";
import type { RawAttachment } from "../src/core/model.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";

function sessionWithAttachments(maxBufferedEvents = 10) {
  return new SharedStreamSession({
    publisher: { kind: "custom" },
    admissionMode: "auto",
    maxBufferedEvents,
    disclosure: { attachmentPolicy: "per_item_approve" },
  });
}

function attachment(name: string, dataBase64: string): RawAttachment {
  return { id: "reused", name, summary: "Synthetic sample", mimeType: "text/plain", kind: "file", dataBase64 };
}

function ingestMessage(session: SharedStreamSession, ...attachments: RawAttachment[]) {
  const result = session.ingest({
    id: "reused-message", ts: Date.now(), kind: "message", role: "user", text: "Samples", attachments,
  });
  if (result.status !== "emitted" || result.event.kind !== "chat") throw new Error("Expected chat");
  return result.event.payload.attachments!;
}

test("each accepted occurrence keeps its own bytes, URL and approval across source ID collisions", () => {
  const session = sessionWithAttachments();
  const { guestId } = session.knock();
  const sample = (name: string) => attachment(name, Buffer.from(name).toString("base64"));
  const first = ingestMessage(session, sample("one.txt"))[0]!;
  expect(session.approveAttachment(first.id)).toBe(true);
  const oldUrl = first.url;
  const later = ingestMessage(session, sample("two.txt"), sample("three.txt"), sample(".env"));
  expect(later.map(a => a.name)).toEqual(["two.txt", "three.txt"]);
  const all = [first, ...later];
  expect(new Set(all.map(a => a.id)).size).toBe(3);
  for (const a of all) {
    expect(a.summary).toBe("Synthetic sample");
    expect(session.getAttachmentForHost(a.id)?.bytes.toString()).toBe(a.name);
  }
  expect(first.url).toBe(oldUrl);
  expect(session.getAttachmentForGuest(guestId, first.id)?.bytes.toString()).toBe("one.txt");
  for (const a of later) expect(session.getAttachmentForGuest(guestId, a.id)).toBeUndefined();
  expect(session.approveAttachment("reused")).toBe(false);
  session.approveAttachment(later[1]!.id);
  session.revokeAttachment(first.id);
  expect(session.getAttachmentForGuest(guestId, first.id)).toBeUndefined();
  expect(session.getAttachmentForGuest(guestId, later[1]!.id)?.bytes.toString()).toBe("three.txt");
});

test("permissive base64 decoding retains only the actual bytes", () => {
  const session = sessionWithAttachments();
  const item = ingestMessage(session, attachment("sample.txt", "YQ==" + " ".repeat(100_000)))[0]!;
  const bytes = session.getAttachmentForHost(item.id)!.bytes;
  expect(bytes.toString()).toBe("a");
  expect(bytes.buffer.byteLength).toBe(bytes.byteLength);
});

test("byte ceilings and event eviction release stored bytes and invalidate sharing metadata", () => {
  const session = sessionWithAttachments(2);
  const { guestId } = session.knock();
  const limit = 4 * 1024 * 1024;
  const full = attachment("full.txt", Buffer.alloc(limit, 65).toString("base64"));
  const old = ingestMessage(session, full)[0]!;
  session.approveAttachment(old.id);
  // One byte over the limit still fits the padded base64 length of a full attachment.
  const oversized = attachment("oversized.txt", Buffer.alloc(limit + 1, 66).toString("base64"));
  const [over, ...kept] = ingestMessage(session, oversized, full, full, full, full);
  expect(session.getAttachmentForHost(over!.id)).toBeUndefined();
  expect(session.getAttachmentForGuest(guestId, old.id)).toBeUndefined();
  expect(session.approveAttachment(old.id)).toBe(false);
  expect(old.shared).toBe(false);
  expect(old.url).toBeUndefined();
  session.setAttachmentPolicy("auto_share");
  for (const a of [old, over!]) {
    expect(a.shared).toBe(false);
    expect(a.url).toBeUndefined();
  }
  for (const a of kept) {
    expect(a.shared).toBe(true);
    expect(session.getAttachmentForGuest(guestId, a.id)?.bytes.length).toBe(limit);
  }
  session.approveAttachment(kept[0]!.id);
  session.setAttachmentPolicy("summary_only");
  for (const unavailable of [old.id, over!.id, "unknown"]) {
    expect(session.approveAttachment(unavailable)).toBe(false);
    expect(session.getStream().disclosure.attachmentPolicy).toBe("summary_only");
    expect(session.getAttachmentForGuest(guestId, kept[0]!.id)).toBeUndefined();
  }
  for (let i = 0; i < 2; i++) {
    session.ingest({ kind: "goal_update", id: "goal", ts: Date.now(), goal: "Next" });
  }
  for (const a of kept) {
    expect(session.getAttachmentForHost(a.id)).toBeUndefined();
    expect(session.approveAttachment(a.id)).toBe(false);
  }
});

test("projection limits each message and the store evicts the oldest tiny attachments", () => {
  const session = sessionWithAttachments();
  session.setAttachmentPolicy("auto_share");
  const batch = Array.from({ length: 1000 }, (_, i) =>
    attachment(`sample-${i}.txt`, i % 2 ? "YQ==" : " "));
  const retained = Array.from({ length: 5 }, () => {
    const items = ingestMessage(session, ...batch);
    expect(items.map(a => a.name)).toEqual(batch.slice(0, 16).map(a => a.name));
    return items;
  }).flat();
  for (const [index, item] of retained.entries()) {
    const stored = index >= 16;
    expect(session.getAttachmentForHost(item.id)?.bytes.length).toBe(stored ? index % 2 : undefined);
    expect(item.shared).toBe(stored);
    expect(Boolean(item.url)).toBe(stored);
  }
});

test("retained history, search, markdown and SSE backlog honor current raw-output gates", async () => {
  const session = sessionWithAttachments();
  session.setDisclosure({ includeRawStdout: true, includeRawFileContent: true });
  const { guestId } = session.knock();
  const ts = Date.now();
  const rawStdout = "synthetic stdout marker";
  const rawFileContent = "synthetic content marker";
  session.ingest({ id: "tool", ts, kind: "tool_call", toolName: "Read", summary: "fixture", rawStdout, rawFileContent });
  session.ingest({ id: "file", ts, kind: "file_change", filePath: "fixture.txt", changeType: "modify", rawFileContent });
  for (const includeRawStdout of [true, false]) {
    for (const includeRawFileContent of [true, false]) {
      session.setDisclosure({ includeRawStdout, includeRawFileContent });
      const events = session.getRecentEventsForGuest(guestId);
      expect(session.searchEventsForGuest(guestId, rawStdout)).toHaveLength(includeRawStdout ? 1 : 0);
      expect(session.searchEventsForGuest(guestId, rawFileContent)).toHaveLength(includeRawFileContent ? 2 : 0);
      expect(session.searchEventsForGuest(guestId, "fixture")).toEqual(events);
      for (const event of events) {
        if (event.kind !== "activity" && event.kind !== "file_change") throw new Error("Unexpected event");
        const stdoutPresent = event.kind === "activity" && includeRawStdout;
        expect("rawStdout" in event.payload).toBe(stdoutPresent);
        expect("rawFileContent" in event.payload).toBe(includeRawFileContent);
        expect(event.payload.suppressedFields).toEqual([
          ...(event.kind === "activity" && !includeRawStdout ? ["rawStdout"] : []),
          ...(!includeRawFileContent ? ["rawFileContent"] : []),
        ]);
      }
    }
  }
  expect(session.renderMarkdownContext()).not.toContain(rawStdout);
  expect(session.renderMarkdownContext()).not.toContain(rawFileContent);

  const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
  const { localUrl } = await sidecar.start();
  const abort = new AbortController();
  const timeout = setTimeout(() => abort.abort(), 3000);
  try {
    const knock = await fetch(`${localUrl}/api/knock`, { method: "POST" });
    const { guestToken } = await knock.json() as { guestToken: string };
    const response = await fetch(`${localUrl}/api/stream/sse`, {
      headers: { Authorization: `Bearer ${guestToken}` }, signal: abort.signal,
    });
    const reader = response.body!.getReader();
    let frames = "";
    while (!/id: 2\nevent: stream_event\ndata: [^\n]*\n\n/.test(frames)) {
      const { value, done } = await reader.read();
      if (done) throw new Error("Backlog incomplete");
      frames += new TextDecoder().decode(value);
    }
    expect(frames).not.toContain(rawStdout);
    expect(frames).not.toContain(rawFileContent);
    expect(frames).toContain('"suppressedFields":["rawStdout","rawFileContent"]');
  } finally {
    clearTimeout(timeout);
    abort.abort();
    await sidecar.close();
  }
});
