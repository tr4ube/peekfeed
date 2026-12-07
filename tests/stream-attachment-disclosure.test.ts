import { expect, spyOn, test } from "bun:test";
import type { ProjectedStreamEvent, RawAttachment } from "../src/core/model.ts";
import { SharedStreamSession, sanitizeProjectedEventForDisclosure } from "../src/core/stream.ts";
import * as scrubber from "../src/security/scrubber.ts";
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

function getRetainedAttachments(session: SharedStreamSession) {
  return session
    .getHostPreviewEvents({ afterSeq: 0 })
    .flatMap((ev) => (ev.kind === "chat" ? (ev.payload.attachments ?? []) : []));
}

function getRetainedAttachment(session: SharedStreamSession, attachmentId: string) {
  return getRetainedAttachments(session).find((a) => a.id === attachmentId);
}

test("each accepted occurrence keeps its own bytes, URL and approval across source ID collisions", () => {
  const session = sessionWithAttachments();
  const { guestId } = session.knock();
  const sample = (name: string) => attachment(name, Buffer.from(name).toString("base64"));
  const first = ingestMessage(session, sample("one.txt"))[0]!;
  expect(session.approveAttachment(first.id)).toBe(true);
  const oldUrl = getRetainedAttachment(session, first.id)?.url;
  expect(oldUrl).toBe(`/api/stream/attachments/${first.id}`);
  const later = ingestMessage(session, sample("two.txt"), sample("three.txt"), sample(".env"));
  expect(later.map(a => a.name)).toEqual(["two.txt", "three.txt"]);
  const all = [first, ...later];
  expect(new Set(all.map(a => a.id)).size).toBe(3);
  for (const a of all) {
    expect(a.summary).toBe("Synthetic sample");
    expect(session.getAttachmentForHost(a.id)?.bytes.toString()).toBe(a.name);
  }
  expect(getRetainedAttachment(session, first.id)?.url).toBe(oldUrl);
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
  expect(getRetainedAttachment(session, old.id)?.shared).toBe(false);
  expect(getRetainedAttachment(session, old.id)?.url).toBeUndefined();
  session.setAttachmentPolicy("auto_share");
  for (const a of [old, over!]) {
    const current = getRetainedAttachment(session, a.id)!;
    expect(current.shared).toBe(false);
    expect(current.url).toBeUndefined();
  }
  for (const a of kept) {
    const current = getRetainedAttachment(session, a.id)!;
    expect(current.shared).toBe(true);
    expect(current.url).toBe(`/api/stream/attachments/${a.id}`);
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
  const currentById = new Map(getRetainedAttachments(session).map((a) => [a.id, a]));
  for (const [index, item] of retained.entries()) {
    const stored = index >= 16;
    const current = currentById.get(item.id)!;
    expect(session.getAttachmentForHost(item.id)?.bytes.length).toBe(stored ? index % 2 : undefined);
    expect(current.shared).toBe(stored);
    expect(Boolean(current.url)).toBe(stored);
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

test("Astra Re-review 1: subagent log restrictions survive history reload, search, and SSE backlog while preserving explicitly expanded children", async () => {
  const session = new SharedStreamSession({
    publisher: { kind: "claude" },
    scope: { kind: "session", cutoff: { mode: "all" } },
    admissionMode: "auto",
    disclosure: { level: "activity_plus_chat", includeSubagentLogs: true },
  });

  const ts = Date.now();
  session.ingest({
    id: "sub-ev-1",
    ts,
    kind: "subagent_event",
    parentEventId: "root-1",
    childId: "child-alpha",
    title: "Alpha Subagent",
    status: "done",
    summary: "Alpha summary",
    rawTranscript: "SYNTHETIC_ALPHA_TRANSCRIPT_SECRET",
    rawToolLog: "SYNTHETIC_ALPHA_TOOLLOG_SECRET",
  });
  session.ingest({
    id: "sub-ev-2",
    ts: ts + 1,
    kind: "subagent_event",
    parentEventId: "root-1",
    childId: "child-beta",
    title: "Beta Subagent",
    status: "done",
    summary: "Beta summary",
    rawTranscript: "SYNTHETIC_BETA_TRANSCRIPT_SECRET",
    rawToolLog: "SYNTHETIC_BETA_TOOLLOG_SECRET",
  });

  const beforeGuest = session.knock({ guestName: "BeforeToggle" });
  const beforeEvents = session.getRecentEventsForGuest(beforeGuest.guestId);
  expect(beforeEvents).toHaveLength(2);
  for (const ev of beforeEvents) {
    expect(ev.kind).toBe("subagent_summary");
    if (ev.kind === "subagent_summary") {
      expect(ev.payload.logsHidden).toBe(false);
      expect(ev.payload.transcript).toBeDefined();
      expect(ev.payload.toolLog).toBeDefined();
    }
  }

  // Host disables global includeSubagentLogs -> fresh guest reload/search/SSE must strip BOTH transcript and toolLog
  session.setDisclosure({ includeSubagentLogs: false });

  const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
  const { localUrl } = await sidecar.start();
  const abort = new AbortController();
  const timeout = setTimeout(() => abort.abort(), 3000);
  try {
    const knockRes = await fetch(`${localUrl}/api/knock`, { method: "POST" });
    const { guestId, guestToken } = (await knockRes.json()) as { guestId: string; guestToken: string };

    const eventsRes = await fetch(`${localUrl}/api/stream/events?afterSeq=0&limit=50`, {
      headers: { Authorization: `Bearer ${guestToken}` },
    });
    expect(eventsRes.status).toBe(200);
    const eventsBody = (await eventsRes.json()) as {
      events: Array<{ id: string; kind: string; payload: Record<string, unknown> }>;
    };
    expect(eventsBody.events).toHaveLength(2);
    for (const ev of eventsBody.events) {
      expect(ev.payload.logsHidden).toBe(true);
      expect(ev.payload.transcript).toBeUndefined();
      expect(ev.payload.toolLog).toBeUndefined();
    }
    expect(session.searchEventsForGuest(guestId, "SYNTHETIC_ALPHA_TRANSCRIPT_SECRET")).toHaveLength(0);
    expect(session.searchEventsForGuest(guestId, "SYNTHETIC_ALPHA_TOOLLOG_SECRET")).toHaveLength(0);
    expect(session.searchEventsForGuest(guestId, "SYNTHETIC_BETA_TRANSCRIPT_SECRET")).toHaveLength(0);
    expect(session.searchEventsForGuest(guestId, "SYNTHETIC_BETA_TOOLLOG_SECRET")).toHaveLength(0);

    // Host explicitly expands ONLY child-alpha while global includeSubagentLogs remains false
    session.expandSubagent("child-alpha");

    const selectiveRes = await fetch(`${localUrl}/api/stream/events?afterSeq=0&limit=50`, {
      headers: { Authorization: `Bearer ${guestToken}` },
    });
    const selectiveBody = (await selectiveRes.json()) as {
      events: Array<{ id: string; kind: string; payload: Record<string, unknown> }>;
    };
    const alphaEv = selectiveBody.events.find((e) => e.id === "sub-ev-1")!;
    const betaEv = selectiveBody.events.find((e) => e.id === "sub-ev-2")!;
    expect(alphaEv.payload.logsHidden).toBe(false);
    expect(alphaEv.payload.transcript).toBe("SYNTHETIC_ALPHA_TRANSCRIPT_SECRET");
    expect(alphaEv.payload.toolLog).toBe("SYNTHETIC_ALPHA_TOOLLOG_SECRET");
    expect(betaEv.payload.logsHidden).toBe(true);
    expect(betaEv.payload.transcript).toBeUndefined();
    expect(betaEv.payload.toolLog).toBeUndefined();

    expect(session.searchEventsForGuest(guestId, "SYNTHETIC_ALPHA_TRANSCRIPT_SECRET")).toHaveLength(1);
    expect(session.searchEventsForGuest(guestId, "SYNTHETIC_ALPHA_TOOLLOG_SECRET")).toHaveLength(1);
    expect(session.searchEventsForGuest(guestId, "SYNTHETIC_BETA_TRANSCRIPT_SECRET")).toHaveLength(0);
    expect(session.searchEventsForGuest(guestId, "SYNTHETIC_BETA_TOOLLOG_SECRET")).toHaveLength(0);

    // SSE backlog honors per-child expansion too
    const sseRes = await fetch(`${localUrl}/api/stream/sse`, {
      headers: { Authorization: `Bearer ${guestToken}` },
      signal: abort.signal,
    });
    const reader = sseRes.body!.getReader();
    let frames = "";
    while (!/id: 2\nevent: stream_event\ndata: [^\n]*\n\n/.test(frames)) {
      const { value, done } = await reader.read();
      if (done) throw new Error("SSE backlog incomplete");
      frames += new TextDecoder().decode(value);
    }
    expect(frames).toContain("SYNTHETIC_ALPHA_TRANSCRIPT_SECRET");
    expect(frames).toContain("SYNTHETIC_ALPHA_TOOLLOG_SECRET");
    expect(frames).not.toContain("SYNTHETIC_BETA_TRANSCRIPT_SECRET");
    expect(frames).not.toContain("SYNTHETIC_BETA_TOOLLOG_SECRET");

    // Collapsing child-alpha revokes both transcript and toolLog again on reload
    session.collapseSubagent("child-alpha");
    const afterCollapse = session.getRecentEventsForGuest(guestId);
    for (const ev of afterCollapse) {
      expect(ev.kind).toBe("subagent_summary");
      if (ev.kind === "subagent_summary") {
        expect(ev.payload.logsHidden).toBe(true);
        expect(ev.payload.transcript).toBeUndefined();
        expect(ev.payload.toolLog).toBeUndefined();
      }
    }
  } finally {
    clearTimeout(timeout);
    abort.abort();
    await sidecar.close();
  }
});

test("Astra Re-review 2: idle connected SSE viewer immediately receives disclosure push on attachment approval and revocation", async () => {
  const session = sessionWithAttachments();
  const sampleAtt = ingestMessage(
    session,
    attachment("diagram.txt", Buffer.from("synthetic-attachment-payload").toString("base64")),
  )[0]!;
  expect(sampleAtt.shared).toBe(false);
  expect(sampleAtt.url).toBeUndefined();

  const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
  const { localUrl } = await sidecar.start();
  const abort = new AbortController();
  const timeout = setTimeout(() => abort.abort(), 5000);
  try {
    const knockRes = await fetch(`${localUrl}/api/knock`, { method: "POST" });
    const { guestToken } = (await knockRes.json()) as { guestToken: string };

    const sseRes = await fetch(`${localUrl}/api/stream/sse`, {
      headers: { Authorization: `Bearer ${guestToken}` },
      signal: abort.signal,
    });
    const reader = sseRes.body!.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    const waitForPattern = async (pattern: RegExp, label: string) => {
      while (!pattern.test(buffer)) {
        const { value, done } = await reader.read();
        if (done) throw new Error(`SSE closed while waiting for ${label}`);
        buffer += decoder.decode(value, { stream: true });
      }
    };

    // Wait for initial disclosure + backlog event (idle viewer, no further events ingested)
    await waitForPattern(/event: disclosure\ndata: [^\n]+\n\n/, "initial disclosure");
    await waitForPattern(/id: 1\nevent: stream_event\ndata: [^\n]+\n\n/, "initial backlog");
    const countDisclosures = () => (buffer.match(/event: disclosure\ndata: [^\n]+\n\n/g) ?? []).length;
    expect(countDisclosures()).toBe(1);

    // Direction 1: Approve attachment while viewer is completely idle -> immediate SSE disclosure push
    const revBeforeApprove = session.getDisclosureRevision();
    expect(session.approveAttachment(sampleAtt.id)).toBe(true);
    expect(session.getDisclosureRevision()).toBe(revBeforeApprove + 1);
    await waitForPattern(/(?:event: disclosure\ndata: [^\n]+\n\n[\s\S]*){2}/, "approval disclosure push");
    expect(countDisclosures()).toBe(2);

    const afterApproveRes = await fetch(`${localUrl}/api/stream/events?afterSeq=0&limit=50`, {
      headers: { Authorization: `Bearer ${guestToken}` },
    });
    const afterApproveBody = (await afterApproveRes.json()) as {
      disclosureRevision: number;
      events: Array<{ payload: { attachments?: Array<{ id: string; shared: boolean; url?: string }> } }>;
    };
    expect(afterApproveBody.disclosureRevision).toBe(revBeforeApprove + 1);
    expect(afterApproveBody.events[0]!.payload.attachments![0]!.shared).toBe(true);
    expect(afterApproveBody.events[0]!.payload.attachments![0]!.url).toBe(`/api/stream/attachments/${sampleAtt.id}`);

    // Direction 2: Revoke attachment while viewer is completely idle -> immediate SSE disclosure push
    const revBeforeRevoke = session.getDisclosureRevision();
    session.revokeAttachment(sampleAtt.id);
    expect(session.getDisclosureRevision()).toBe(revBeforeRevoke + 1);
    await waitForPattern(/(?:event: disclosure\ndata: [^\n]+\n\n[\s\S]*){3}/, "revocation disclosure push");
    expect(countDisclosures()).toBe(3);

    const afterRevokeRes = await fetch(`${localUrl}/api/stream/events?afterSeq=0&limit=50`, {
      headers: { Authorization: `Bearer ${guestToken}` },
    });
    const afterRevokeBody = (await afterRevokeRes.json()) as {
      disclosureRevision: number;
      events: Array<{ payload: { attachments?: Array<{ id: string; shared: boolean; url?: string }> } }>;
    };
    expect(afterRevokeBody.disclosureRevision).toBe(revBeforeRevoke + 1);
    expect(afterRevokeBody.events[0]!.payload.attachments![0]!.shared).toBe(false);
    expect(afterRevokeBody.events[0]!.payload.attachments![0]!.url).toBeUndefined();
  } finally {
    clearTimeout(timeout);
    abort.abort();
    await sidecar.close();
  }
});

test("Astra R5-1: enabling redactPii scrubs retained display text across history read, search, status, diff, markdown, and SSE for newly admitted guests", async () => {
  const session = new SharedStreamSession({
    publisher: { kind: "claude" },
    scope: { kind: "session", cutoff: { mode: "all" } },
    admissionMode: "auto",
    disclosure: {
      level: "activity_plus_chat",
      redactPii: false,
      includeRawStdout: true,
      includeRawFileContent: true,
      includeSubagentLogs: true,
    },
  });

  const ts = Date.now();
  const chatEmail = "contact.alpha@example.test";
  const chatPhone = "090-1234-5678";
  const speakerEmail = "speaker.beta@example.test";
  const speakerIdEmail = "speaker-id.iota@example.test";
  const attNameEmail = "notes-gamma@example.test";
  const attNamePhone = "080-9876-5432";
  const attSummaryEmail = "summary.delta@example.test";
  const goalEmail = "goal.epsilon@example.test";
  const toolEmail = "tool.zeta@example.test";
  const fileEmail = "file.eta@example.test";
  const subEmail = "sub.theta@example.test";
  const nestedSubEmail = "nested.kappa@example.test";

  session.ingest({
    id: "pii-goal",
    ts,
    kind: "goal_update",
    goal: `Coordinate release with ${goalEmail}`,
  });
  session.ingest({
    id: "pii-chat",
    ts: ts + 1,
    kind: "message",
    role: "user",
    speaker: { name: `User ${speakerEmail}`, kind: "human", id: speakerIdEmail },
    text: `Reach me at ${chatEmail} or ${chatPhone} regarding SYNTHETIC_PII_ANCHOR`,
    attachments: [
      {
        id: "att-pii-1",
        name: `${attNameEmail}-${attNamePhone}.txt`,
        summary: `Exported for ${attSummaryEmail}`,
        mimeType: "text/plain",
        kind: "file",
        dataBase64: Buffer.from("synthetic").toString("base64"),
      },
    ],
  });
  session.ingest({
    id: "pii-tool",
    ts: ts + 2,
    kind: "tool_call",
    toolName: "bash",
    summary: `Notify ${toolEmail}`,
    command: `echo ${toolEmail}`,
    diffSummary: `Updated contact ${toolEmail}`,
    rawStdout: `stdout contact ${toolEmail}`,
  });
  session.ingest({
    id: "pii-file",
    ts: ts + 3,
    kind: "file_change",
    filePath: `docs/${fileEmail}.md`,
    changeType: "modify",
    diffSummary: `Mentioned ${fileEmail}`,
    rawFileContent: `Author: ${fileEmail}`,
  });
  session.ingest({
    id: "pii-sub",
    ts: ts + 4,
    kind: "subagent_event",
    parentEventId: "pii-chat",
    childId: "child-pii",
    title: `Worker for ${subEmail}`,
    status: "done",
    touchedFiles: [`docs/${fileEmail}.md`],
    summary: `Completed for ${subEmail}`,
    rawTranscript: `Transcript mentions ${subEmail}`,
    rawToolLog: `Tool log mentions ${subEmail}`,
  });
  session.ingest({
    id: "pii-sub-nested",
    ts: ts + 5,
    kind: "subagent_event",
    parentEventId: "pii-chat",
    parentChildId: "child-pii",
    childId: "child-pii-nested",
    title: `Nested worker for ${nestedSubEmail}`,
    status: "done",
    touchedFiles: [`docs/${nestedSubEmail}.md`],
    summary: `Nested summary for ${nestedSubEmail}`,
    rawTranscript: `Nested transcript ${nestedSubEmail}`,
    rawToolLog: `Nested tool log ${nestedSubEmail}`,
  });

  // Approve attachment before tightening PII redaction to verify guest download filename scrubbing too
  const initialEvents = session.getHostPreviewEvents();
  const initialChat = initialEvents.find((e) => e.id === "pii-chat")!;
  const piiAttachmentId =
    initialChat.kind === "chat" ? initialChat.payload.attachments![0]!.id : "";
  expect(session.approveAttachment(piiAttachmentId)).toBe(true);

  // Before tightening: unmasked email is visible while redactPii is false
  const earlyGuest = session.knock({ guestName: "EarlyViewer" });
  expect(session.getStatusForGuest(earlyGuest.guestId).disclosure.redactPii).toBe(false);
  expect(session.searchEventsForGuest(earlyGuest.guestId, chatEmail)).toHaveLength(1);

  // Tighten disclosure by enabling redactPii -> advances disclosureRevision
  const revBefore = session.getDisclosureRevision();
  session.setDisclosure({ redactPii: true });
  expect(session.getDisclosureRevision()).toBe(revBefore + 1);

  const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
  const { localUrl } = await sidecar.start();
  const abort = new AbortController();
  const timeout = setTimeout(() => abort.abort(), 3000);
  try {
    // Newly admitted guest joining AFTER redactPii: true
    const knockRes = await fetch(`${localUrl}/api/knock`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ guestName: "LatePiiViewer" }),
    });
    const { guestId, guestToken } = (await knockRes.json()) as { guestId: string; guestToken: string };
    const authHeaders = { Authorization: `Bearer ${guestToken}` };

    const allSyntheticPii = [
      chatEmail,
      chatPhone,
      speakerEmail,
      speakerIdEmail,
      attNameEmail,
      attNamePhone,
      attSummaryEmail,
      goalEmail,
      toolEmail,
      fileEmail,
      subEmail,
      nestedSubEmail,
    ];

    // 0. Host preview APIs (getHostPreviewEvents, getHostPreviewStatus, getHostPreviewDiffSummary, searchHostPreviewEvents, /api/host/state)
    const hostPreviewEventsJson = JSON.stringify(session.getHostPreviewEvents());
    const hostPreviewStatusJson = JSON.stringify(session.getHostPreviewStatus());
    const hostPreviewDiffJson = JSON.stringify(session.getHostPreviewDiffSummary());
    const hostStateRes = await fetch(`${localUrl}/api/host/state`, {
      headers: { Authorization: `Bearer ${sidecar.hostToken}` },
    });
    expect(hostStateRes.status).toBe(200);
    const hostStateBody = (await hostStateRes.json()) as {
      status: unknown;
      events: unknown[];
      diffs: unknown[];
    };
    const hostStatePreviewJson = JSON.stringify({
      status: hostStateBody.status,
      events: hostStateBody.events,
      diffs: hostStateBody.diffs,
    });
    for (const pii of allSyntheticPii) {
      expect(hostPreviewEventsJson).not.toContain(pii);
      expect(hostPreviewStatusJson).not.toContain(pii);
      expect(hostPreviewDiffJson).not.toContain(pii);
      expect(hostStatePreviewJson).not.toContain(pii);
      expect(session.searchHostPreviewEvents(pii)).toHaveLength(0);
    }

    // 1. Status advertises redactPii: true and scrubs currentGoal, activeFiles, subagents (including nested)
    const statusRes = await fetch(`${localUrl}/api/stream/status`, { headers: authHeaders });
    expect(statusRes.status).toBe(200);
    const statusBody = (await statusRes.json()) as {
      disclosure: { redactPii: boolean };
      currentGoal?: string;
      activeFiles: string[];
      subagents: Array<{
        title: string;
        finalSummary?: string;
        touchedFiles: string[];
        children: Array<{ title: string; finalSummary?: string; touchedFiles: string[] }>;
      }>;
    };
    expect(statusBody.disclosure.redactPii).toBe(true);
    expect(statusBody.currentGoal).toContain("[REDACTED:EMAIL]");
    expect(statusBody.subagents[0]!.children).toHaveLength(1);
    const statusJson = JSON.stringify(statusBody);
    for (const pii of allSyntheticPii) {
      expect(statusJson).not.toContain(pii);
    }

    // 2. History read (both direct API and HTTP /api/stream/events) scrubs all retained PII
    const directEvents = session.getRecentEventsForGuest(guestId);
    expect(directEvents).toHaveLength(6);
    const eventsRes = await fetch(`${localUrl}/api/stream/events?afterSeq=0&limit=50`, { headers: authHeaders });
    expect(eventsRes.status).toBe(200);
    const eventsBody = (await eventsRes.json()) as {
      disclosure: { redactPii: boolean };
      events: Array<{ id: string; kind: string; payload: Record<string, unknown>; redactions: { count: number; categories: string[] } }>;
    };
    expect(eventsBody.disclosure.redactPii).toBe(true);
    expect(eventsBody.events).toHaveLength(6);
    const eventsJson = JSON.stringify(eventsBody.events);
    for (const pii of allSyntheticPii) {
      expect(eventsJson).not.toContain(pii);
    }
    const chatEv = eventsBody.events.find((e) => e.id === "pii-chat")!;
    expect(String(chatEv.payload.text)).toContain("[REDACTED:EMAIL]");
    expect(String(chatEv.payload.text)).toContain("[REDACTED:PHONE]");
    expect(String(chatEv.payload.text)).toContain("SYNTHETIC_PII_ANCHOR");
    expect(chatEv.redactions.categories).toContain("pii_email");
    expect(chatEv.redactions.categories).toContain("pii_phone");

    // 2b. Guest attachment download scrubs retained PII from filename & Content-Disposition
    const guestAtt = session.getAttachmentForGuest(guestId, piiAttachmentId);
    expect(guestAtt).toBeDefined();
    expect(guestAtt!.name).not.toContain(attNameEmail);
    expect(guestAtt!.name).not.toContain(attNamePhone);
    const attDownloadRes = await fetch(`${localUrl}/api/stream/attachments/${piiAttachmentId}`, {
      headers: authHeaders,
    });
    expect(attDownloadRes.status).toBe(200);
    const contentDisposition = attDownloadRes.headers.get("content-disposition") ?? "";
    expect(contentDisposition).not.toContain("notes-gamma");
    expect(contentDisposition).not.toContain(attNamePhone);

    // 3. Search (both direct API and HTTP /api/stream/search) CANNOT match scrubbed PII and returns scrubbed results
    for (const query of [
      chatEmail,
      "contact.alpha",
      chatPhone,
      speakerEmail,
      speakerIdEmail,
      goalEmail,
      toolEmail,
      fileEmail,
      subEmail,
      nestedSubEmail,
    ]) {
      expect(session.searchEventsForGuest(guestId, query)).toHaveLength(0);
      const searchRes = await fetch(`${localUrl}/api/stream/search?q=${encodeURIComponent(query)}`, {
        headers: authHeaders,
      });
      expect(searchRes.status).toBe(200);
      const searchBody = (await searchRes.json()) as { events: unknown[] };
      expect(searchBody.events).toHaveLength(0);
    }

    const anchorSearchRes = await fetch(
      `${localUrl}/api/stream/search?q=${encodeURIComponent("SYNTHETIC_PII_ANCHOR")}`,
      { headers: authHeaders },
    );
    expect(anchorSearchRes.status).toBe(200);
    const anchorSearchBody = (await anchorSearchRes.json()) as {
      events: Array<{ id: string; payload: { text: string } }>;
    };
    expect(anchorSearchBody.events).toHaveLength(1);
    expect(anchorSearchBody.events[0]!.id).toBe("pii-chat");
    expect(anchorSearchBody.events[0]!.payload.text).toContain("[REDACTED:EMAIL]");
    expect(anchorSearchBody.events[0]!.payload.text).not.toContain(chatEmail);
    expect(anchorSearchBody.events[0]!.payload.text).not.toContain(chatPhone);

    // 4. Diff summary and Markdown context also scrub PII
    const diffRes = await fetch(`${localUrl}/api/stream/diff`, { headers: authHeaders });
    expect(diffRes.status).toBe(200);
    const diffJson = JSON.stringify(await diffRes.json());
    const mdRes = await fetch(`${localUrl}/context.md`, { headers: authHeaders });
    expect(mdRes.status).toBe(200);
    const mdText = await mdRes.text();
    for (const pii of allSyntheticPii) {
      expect(diffJson).not.toContain(pii);
      expect(mdText).not.toContain(pii);
    }

    // 5. SSE backlog for the newly admitted guest also scrubs PII
    const sseRes = await fetch(`${localUrl}/api/stream/sse`, {
      headers: authHeaders,
      signal: abort.signal,
    });
    const reader = sseRes.body!.getReader();
    let sseFrames = "";
    while (!/id: 6\nevent: stream_event\ndata: [^\n]*\n\n/.test(sseFrames)) {
      const { value, done } = await reader.read();
      if (done) throw new Error("SSE backlog ended early");
      sseFrames += new TextDecoder().decode(value);
    }
    for (const pii of allSyntheticPii) {
      expect(sseFrames).not.toContain(pii);
    }
    expect(sseFrames).toContain("[REDACTED:EMAIL]");
    expect(sseFrames).toContain("[REDACTED:PHONE]");
  } finally {
    clearTimeout(timeout);
    abort.abort();
    await sidecar.close();
  }
});

test("Astra R6-2: revoking an auto_share attachment removes its URL, advances disclosure revision, notifies SSE, returns 403 on download, and can be re-approved", async () => {
  const session = new SharedStreamSession({
    publisher: { kind: "custom" },
    admissionMode: "auto",
    disclosure: { attachmentPolicy: "auto_share" },
  });

  const [revokedAtt, keptAtt] = ingestMessage(
    session,
    attachment("auto-revoked.txt", Buffer.from("synthetic-auto-revoked-bytes").toString("base64")),
    attachment("auto-kept.txt", Buffer.from("synthetic-auto-kept-bytes").toString("base64")),
  );
  expect(revokedAtt!.shared).toBe(true);
  expect(revokedAtt!.url).toBe(`/api/stream/attachments/${revokedAtt!.id}`);
  expect(keptAtt!.shared).toBe(true);
  expect(keptAtt!.url).toBe(`/api/stream/attachments/${keptAtt!.id}`);
  expect(session.isAttachmentShared(revokedAtt!.id)).toBe(true);
  expect(session.isAttachmentShared(keptAtt!.id)).toBe(true);

  const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
  const { localUrl } = await sidecar.start();
  const abort = new AbortController();
  const timeout = setTimeout(() => abort.abort(), 5000);
  try {
    const knockRes = await fetch(`${localUrl}/api/knock`, { method: "POST" });
    const { guestId, guestToken } = (await knockRes.json()) as { guestId: string; guestToken: string };
    const authHeaders = { Authorization: `Bearer ${guestToken}` };
    const hostHeaders = { Authorization: `Bearer ${sidecar.hostToken}` };

    // Both auto-shared attachments are downloadable initially
    const initialRevokedRes = await fetch(`${localUrl}/api/stream/attachments/${revokedAtt!.id}`, {
      headers: authHeaders,
    });
    expect(initialRevokedRes.status).toBe(200);
    expect(await initialRevokedRes.text()).toBe("synthetic-auto-revoked-bytes");

    // Open idle SSE stream so we verify live disclosure push on revoke & re-approve
    const sseRes = await fetch(`${localUrl}/api/stream/sse`, {
      headers: authHeaders,
      signal: abort.signal,
    });
    const reader = sseRes.body!.getReader();
    const decoder = new TextDecoder();
    let sseBuf = "";
    const waitForPattern = async (pattern: RegExp, label: string) => {
      while (!pattern.test(sseBuf)) {
        const { value, done } = await reader.read();
        if (done) throw new Error(`SSE closed while waiting for ${label}`);
        sseBuf += decoder.decode(value, { stream: true });
      }
    };
    await waitForPattern(/event: disclosure\ndata: [^\n]+\n\n/, "initial disclosure");
    await waitForPattern(/id: 1\nevent: stream_event\ndata: [^\n]+\n\n/, "initial backlog");

    // Revoke the first auto-shared attachment via host endpoint
    const revBeforeRevoke = session.getDisclosureRevision();
    const revokeHttpRes = await fetch(`${localUrl}/api/host/attachments/${revokedAtt!.id}/revoke`, {
      method: "POST",
      headers: hostHeaders,
    });
    expect(revokeHttpRes.status).toBe(200);
    expect(session.getDisclosureRevision()).toBe(revBeforeRevoke + 1);
    expect(session.isAttachmentShared(revokedAtt!.id)).toBe(false);
    expect(session.isAttachmentShared(keptAtt!.id)).toBe(true);
    await waitForPattern(/(?:event: disclosure\ndata: [^\n]+\n\n[\s\S]*){2}/, "auto_share revoke disclosure push");

    // Projected events omit URL for the revoked attachment while preserving the other auto-shared item
    const hostPreview = session.getHostPreviewEvents();
    const hostChat = hostPreview[0]!;
    if (hostChat.kind !== "chat") throw new Error("Expected chat");
    const hostRevoked = hostChat.payload.attachments!.find((a) => a.id === revokedAtt!.id)!;
    const hostKept = hostChat.payload.attachments!.find((a) => a.id === keptAtt!.id)!;
    expect(hostRevoked.shared).toBe(false);
    expect(hostRevoked.url).toBeUndefined();
    expect("url" in hostRevoked).toBe(false);
    expect(hostKept.shared).toBe(true);
    expect(hostKept.url).toBe(`/api/stream/attachments/${keptAtt!.id}`);

    const eventsRes = await fetch(`${localUrl}/api/stream/events?afterSeq=0&limit=50`, {
      headers: authHeaders,
    });
    expect(eventsRes.status).toBe(200);
    const eventsBody = (await eventsRes.json()) as {
      disclosureRevision: number;
      events: Array<{ payload: { attachments?: Array<{ id: string; shared: boolean; url?: string }> } }>;
    };
    expect(eventsBody.disclosureRevision).toBe(revBeforeRevoke + 1);
    const guestRevoked = eventsBody.events[0]!.payload.attachments!.find((a) => a.id === revokedAtt!.id)!;
    const guestKept = eventsBody.events[0]!.payload.attachments!.find((a) => a.id === keptAtt!.id)!;
    expect(guestRevoked.shared).toBe(false);
    expect(guestRevoked.url).toBeUndefined();
    expect(guestKept.shared).toBe(true);
    expect(guestKept.url).toBe(`/api/stream/attachments/${keptAtt!.id}`);

    // Guest download returns 403 for revoked attachment and 200 for the remaining auto-shared attachment
    expect(session.getAttachmentForGuest(guestId, revokedAtt!.id)).toBeUndefined();
    const revokedDownloadRes = await fetch(`${localUrl}/api/stream/attachments/${revokedAtt!.id}`, {
      headers: authHeaders,
    });
    expect(revokedDownloadRes.status).toBe(403);
    const keptDownloadRes = await fetch(`${localUrl}/api/stream/attachments/${keptAtt!.id}`, {
      headers: authHeaders,
    });
    expect(keptDownloadRes.status).toBe(200);
    expect(await keptDownloadRes.text()).toBe("synthetic-auto-kept-bytes");

    // Markdown context omits download URL for revoked attachment
    const mdText = session.renderMarkdownContext();
    expect(mdText).not.toContain(`/api/stream/attachments/${revokedAtt!.id}`);
    expect(mdText).toContain(`/api/stream/attachments/${keptAtt!.id}`);

    // Re-revoking is idempotent (does not bump disclosureRevision again)
    const revAfterFirstRevoke = session.getDisclosureRevision();
    session.revokeAttachment(revokedAtt!.id);
    expect(session.getDisclosureRevision()).toBe(revAfterFirstRevoke);

    // Explicitly re-approving clears the per-item revocation, restores URL, advances revision, and allows download again
    const revBeforeReapprove = session.getDisclosureRevision();
    expect(session.approveAttachment(revokedAtt!.id)).toBe(true);
    expect(session.getDisclosureRevision()).toBe(revBeforeReapprove + 1);
    expect(session.isAttachmentShared(revokedAtt!.id)).toBe(true);
    await waitForPattern(/(?:event: disclosure\ndata: [^\n]+\n\n[\s\S]*){3}/, "re-approve disclosure push");

    const reapprovedDownloadRes = await fetch(`${localUrl}/api/stream/attachments/${revokedAtt!.id}`, {
      headers: authHeaders,
    });
    expect(reapprovedDownloadRes.status).toBe(200);
    expect(await reapprovedDownloadRes.text()).toBe("synthetic-auto-revoked-bytes");
  } finally {
    clearTimeout(timeout);
    abort.abort();
    await sidecar.close();
  }
});

test("Astra R7-1: enabling redactPii scrubs retained and live subagent identifiers across history, status tree, search, markdown, and SSE", async () => {
  const session = new SharedStreamSession({
    publisher: { kind: "claude" },
    scope: { kind: "session", cutoff: { mode: "all" } },
    admissionMode: "auto",
    disclosure: {
      level: "activity_plus_chat",
      redactPii: false,
      includeSubagentLogs: true,
    },
  });

  const ts = Date.now();
  const parentChildEmail = "lead-parent@example.test";
  const childEmail = "agent@example.test";
  const liveChildEmail = "live-agent@example.test";
  const rootEventEmail = "evt-root@example.test";
  const parentEventEmail = "evt-parent@example.test";
  const childEventIdEmail = "sub-id-child@example.test";

  session.ingest({
    id: `sub:${rootEventEmail}`,
    ts,
    kind: "subagent_event",
    parentEventId: `root:${parentEventEmail}`,
    childId: `lead:${parentChildEmail}`,
    title: "Lead subagent SYNTHETIC_SUBID_ANCHOR",
    status: "done",
    summary: "Lead finished",
  });
  session.ingest({
    id: childEventIdEmail,
    ts: ts + 1,
    kind: "subagent_event",
    parentEventId: `sub:${rootEventEmail}`,
    parentChildId: `lead:${parentChildEmail}`,
    childId: childEmail,
    title: "Child subagent SYNTHETIC_SUBID_ANCHOR",
    status: "done",
    summary: "Child finished",
  });

  // Before tightening: raw PII subagent IDs are visible while redactPii is false
  const earlyGuest = session.knock({ guestName: "BeforeSubagentPiiToggle" });
  expect(JSON.stringify(session.getRecentEventsForGuest(earlyGuest.guestId))).toContain(childEmail);
  expect(JSON.stringify(session.getStatusForGuest(earlyGuest.guestId).subagents)).toContain(childEmail);

  // Enable redactPii after ingestion
  session.setDisclosure({ redactPii: true });

  // Also ingest a live subagent event while redactPii is active to verify projection-time consistency
  const liveIngest = session.ingest({
    id: `live:${liveChildEmail}`,
    ts: ts + 2,
    kind: "subagent_event",
    parentEventId: `sub:${rootEventEmail}`,
    parentChildId: `lead:${parentChildEmail}`,
    childId: `worker:${liveChildEmail}`,
    title: "Live subagent SYNTHETIC_SUBID_ANCHOR",
    status: "done",
    summary: "Live finished",
  });
  expect(liveIngest.status).toBe("emitted");
  if (liveIngest.status !== "emitted" || liveIngest.event.kind !== "subagent_summary") {
    throw new Error("Expected emitted subagent_summary");
  }
  expect(liveIngest.event.id).toMatch(/^live:\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
  expect(liveIngest.event.payload.parentEventId).toMatch(/^sub:\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
  expect(liveIngest.event.payload.parentChildId).toMatch(/^lead:\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
  expect(liveIngest.event.payload.childId).toMatch(/^worker:\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
  expect(liveIngest.event.redactions.categories).toContain("pii_email");

  const allPii = [
    parentChildEmail,
    childEmail,
    liveChildEmail,
    rootEventEmail,
    parentEventEmail,
    childEventIdEmail,
  ];

  const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
  const { localUrl } = await sidecar.start();
  const abort = new AbortController();
  const timeout = setTimeout(() => abort.abort(), 3000);
  try {
    const knockRes = await fetch(`${localUrl}/api/knock`, { method: "POST" });
    const { guestId, guestToken } = (await knockRes.json()) as { guestId: string; guestToken: string };
    const authHeaders = { Authorization: `Bearer ${guestToken}` };

    // 1. Direct & HTTP guest/host history
    const hostEvents = session.getHostPreviewEvents();
    const guestEvents = session.getRecentEventsForGuest(guestId);
    const httpEventsRes = await fetch(`${localUrl}/api/stream/events?afterSeq=0&limit=50`, {
      headers: authHeaders,
    });
    expect(httpEventsRes.status).toBe(200);
    const httpEventsBody = (await httpEventsRes.json()) as {
      events: Array<{ id: string; kind: string; payload: Record<string, unknown> }>;
    };
    const hostStateRes = await fetch(`${localUrl}/api/host/state`, {
      headers: { Authorization: `Bearer ${sidecar.hostToken}` },
    });
    expect(hostStateRes.status).toBe(200);
    const hostStateBody = (await hostStateRes.json()) as {
      status: unknown;
      events: unknown[];
    };

    // 2. Direct & HTTP status subagent tree
    const hostStatus = session.getHostPreviewStatus();
    const guestStatus = session.getStatusForGuest(guestId);
    const httpStatusRes = await fetch(`${localUrl}/api/stream/status`, { headers: authHeaders });
    expect(httpStatusRes.status).toBe(200);
    const httpStatusBody = (await httpStatusRes.json()) as {
      subagents: Array<{
        childId: string;
        parentEventId: string;
        parentChildId?: string;
        children: Array<{ childId: string; parentEventId: string; parentChildId?: string }>;
      }>;
    };

    // Verify consistent scrubbed HMAC-suffixed IDs across retained events and status tree
    expect(httpStatusBody.subagents).toHaveLength(1);
    const retainedParentNode = httpStatusBody.subagents.find((n) =>
      /^lead:\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/.test(n.childId),
    )!;
    expect(retainedParentNode).toBeDefined();
    expect(retainedParentNode.parentEventId).toMatch(/^root:\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
    expect(retainedParentNode.children).toHaveLength(2);
    const retainedChildNode = retainedParentNode.children.find((n) =>
      /^\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/.test(n.childId),
    )!;
    expect(retainedChildNode).toBeDefined();
    expect(retainedChildNode.parentChildId).toBe(retainedParentNode.childId);
    expect(retainedChildNode.parentEventId).toMatch(/^sub:\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);

    const retainedChildEvent = httpEventsBody.events[1]!;
    expect(retainedChildEvent.id).toMatch(/^\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
    expect(retainedChildEvent.payload.childId).toBe(retainedChildNode.childId);
    expect(retainedChildEvent.payload.parentChildId).toBe(retainedParentNode.childId);
    expect(retainedChildEvent.payload.parentEventId).toBe(retainedChildNode.parentEventId);

    const liveNode = retainedParentNode.children.find((n) =>
      /^worker:\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/.test(n.childId),
    )!;
    expect(liveNode).toBeDefined();
    expect(liveNode.parentChildId).toBe(retainedParentNode.childId);
    expect(liveNode.parentEventId).toBe(retainedChildNode.parentEventId);

    // 3. Markdown context
    const mdDirect = session.renderMarkdownContext();
    const mdRes = await fetch(`${localUrl}/context.md`, { headers: authHeaders });
    expect(mdRes.status).toBe(200);
    const mdHttp = await mdRes.text();

    // 4. SSE backlog
    const sseRes = await fetch(`${localUrl}/api/stream/sse`, {
      headers: authHeaders,
      signal: abort.signal,
    });
    const reader = sseRes.body!.getReader();
    let sseFrames = "";
    while (!/id: 3\nevent: stream_event\ndata: [^\n]*\n\n/.test(sseFrames)) {
      const { value, done } = await reader.read();
      if (done) throw new Error("SSE backlog ended early");
      sseFrames += new TextDecoder().decode(value);
    }

    const surfaces = [
      JSON.stringify(hostEvents),
      JSON.stringify(guestEvents),
      JSON.stringify(httpEventsBody),
      JSON.stringify(hostStateBody.status),
      JSON.stringify(hostStateBody.events),
      JSON.stringify(hostStatus),
      JSON.stringify(guestStatus),
      JSON.stringify(httpStatusBody),
      mdDirect,
      mdHttp,
      sseFrames,
    ];
    for (const pii of allPii) {
      for (const surface of surfaces) {
        expect(surface).not.toContain(pii);
      }
      expect(session.searchEventsForGuest(guestId, pii)).toHaveLength(0);
      expect(session.searchHostPreviewEvents(pii)).toHaveLength(0);
      const searchRes = await fetch(`${localUrl}/api/stream/search?q=${encodeURIComponent(pii)}`, {
        headers: authHeaders,
      });
      expect(searchRes.status).toBe(200);
      const searchBody = (await searchRes.json()) as { events: unknown[] };
      expect(searchBody.events).toHaveLength(0);
    }

    // Search for non-PII anchor returns scrubbed events with zero raw PII
    const anchorSearch = session.searchEventsForGuest(guestId, "SYNTHETIC_SUBID_ANCHOR");
    expect(anchorSearch).toHaveLength(3);
    const anchorJson = JSON.stringify(anchorSearch);
    for (const pii of allPii) {
      expect(anchorJson).not.toContain(pii);
    }
  } finally {
    clearTimeout(timeout);
    abort.abort();
    await sidecar.close();
  }
});

test("Astra R7-2: enabling redactPii scrubs attachment mimeType parameters across history, host preview, guest download, search, markdown, and SSE", async () => {
  const session = new SharedStreamSession({
    publisher: { kind: "custom" },
    scope: { kind: "session", cutoff: { mode: "all" } },
    admissionMode: "auto",
    disclosure: {
      level: "activity_plus_chat",
      redactPii: false,
      attachmentPolicy: "per_item_approve",
    },
  });

  const ts = Date.now();
  const retainedMimeEmail = "dummy@example.test";
  const liveMimeEmail = "live-dummy@example.test";

  const retainedIngest = session.ingest({
    id: "att-mime-retained",
    ts,
    kind: "message",
    role: "user",
    text: "Uploaded file SYNTHETIC_MIME_ANCHOR",
    attachments: [
      {
        id: "raw-mime-1",
        name: "report.txt",
        summary: "Synthetic mime report",
        mimeType: `text/plain; name="${retainedMimeEmail}"`,
        kind: "file",
        dataBase64: Buffer.from("synthetic-mime-body").toString("base64"),
      },
    ],
  });
  expect(retainedIngest.status).toBe("emitted");
  if (retainedIngest.status !== "emitted" || retainedIngest.event.kind !== "chat") {
    throw new Error("Expected emitted chat");
  }
  const retainedAttId = retainedIngest.event.payload.attachments![0]!.id;
  // sanitizeMimeType strips MIME parameters (e.g. ; name="...") immediately at ingestion
  expect(retainedIngest.event.payload.attachments![0]!.mimeType).toBe("text/plain");
  expect(retainedIngest.event.payload.attachments![0]!.mimeType).not.toContain(retainedMimeEmail);
  expect(session.approveAttachment(retainedAttId)).toBe(true);

  // Tighten disclosure by enabling redactPii
  session.setDisclosure({ redactPii: true });

  // Also ingest an attachment while redactPii is already active
  const liveIngest = session.ingest({
    id: "att-mime-live",
    ts: ts + 1,
    kind: "message",
    role: "user",
    text: "Second file SYNTHETIC_MIME_ANCHOR",
    attachments: [
      {
        id: "raw-mime-2",
        name: "report-live.txt",
        summary: "Synthetic live mime report",
        mimeType: `text/plain; name="${liveMimeEmail}"`,
        kind: "file",
        dataBase64: Buffer.from("synthetic-live-mime-body").toString("base64"),
      },
    ],
  });
  expect(liveIngest.status).toBe("emitted");
  if (liveIngest.status !== "emitted" || liveIngest.event.kind !== "chat") {
    throw new Error("Expected emitted chat");
  }
  const liveAttId = liveIngest.event.payload.attachments![0]!.id;
  expect(liveIngest.event.payload.attachments![0]!.mimeType).toBe("text/plain");
  expect(liveIngest.event.payload.attachments![0]!.mimeType).not.toContain(liveMimeEmail);
  expect(session.approveAttachment(liveAttId)).toBe(true);

  const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
  const { localUrl } = await sidecar.start();
  const abort = new AbortController();
  const timeout = setTimeout(() => abort.abort(), 3000);
  try {
    const knockRes = await fetch(`${localUrl}/api/knock`, { method: "POST" });
    const { guestId, guestToken } = (await knockRes.json()) as { guestId: string; guestToken: string };
    const authHeaders = { Authorization: `Bearer ${guestToken}` };
    const hostHeaders = { Authorization: `Bearer ${sidecar.hostToken}` };

    // 1. Direct & HTTP guest history and host preview
    const guestEvents = session.getRecentEventsForGuest(guestId);
    const hostEvents = session.getHostPreviewEvents();
    const httpEventsRes = await fetch(`${localUrl}/api/stream/events?afterSeq=0&limit=50`, {
      headers: authHeaders,
    });
    expect(httpEventsRes.status).toBe(200);
    const httpEventsBody = (await httpEventsRes.json()) as {
      events: Array<{
        id: string;
        payload: { attachments?: Array<{ id: string; mimeType: string }> };
        redactions: { categories: string[] };
      }>;
    };
    const retainedEv = httpEventsBody.events.find((e) => e.id === "att-mime-retained")!;
    expect(retainedEv.payload.attachments![0]!.mimeType).toBe("text/plain");
    expect(retainedEv.payload.attachments![0]!.mimeType).not.toContain(retainedMimeEmail);

    const hostStateRes = await fetch(`${localUrl}/api/host/state`, { headers: hostHeaders });
    expect(hostStateRes.status).toBe(200);
    const hostStateBody = (await hostStateRes.json()) as { events: unknown[] };

    // 2. Stored attachment APIs & HTTP download Content-Type / Content-Disposition
    for (const [attId, email] of [
      [retainedAttId, retainedMimeEmail],
      [liveAttId, liveMimeEmail],
    ] as const) {
      const guestStored = session.getAttachmentForGuest(guestId, attId);
      const hostStored = session.getAttachmentForHost(attId);
      expect(guestStored).toBeDefined();
      expect(hostStored).toBeDefined();
      expect(guestStored!.mimeType).toBe("text/plain");
      expect(hostStored!.mimeType).toBe("text/plain");
      expect(guestStored!.mimeType).not.toContain(email);
      expect(hostStored!.mimeType).not.toContain(email);

      const guestDownloadRes = await fetch(`${localUrl}/api/stream/attachments/${attId}`, {
        headers: authHeaders,
      });
      expect(guestDownloadRes.status).toBe(200);
      expect(guestDownloadRes.headers.get("content-type")).toBe("application/octet-stream");
      expect(guestDownloadRes.headers.get("content-type") ?? "").not.toContain(email);
      expect(guestDownloadRes.headers.get("content-disposition") ?? "").not.toContain(email);

      const hostDownloadRes = await fetch(`${localUrl}/api/host/attachments/${attId}`, {
        headers: hostHeaders,
      });
      expect(hostDownloadRes.status).toBe(200);
      expect(hostDownloadRes.headers.get("content-type")).toBe("application/octet-stream");
      expect(hostDownloadRes.headers.get("content-type") ?? "").not.toContain(email);
      expect(hostDownloadRes.headers.get("content-disposition") ?? "").not.toContain(email);
    }

    // 3. Markdown & SSE backlog
    const mdDirect = session.renderMarkdownContext();
    const mdRes = await fetch(`${localUrl}/context.md`, { headers: authHeaders });
    expect(mdRes.status).toBe(200);
    const mdHttp = await mdRes.text();

    const sseRes = await fetch(`${localUrl}/api/stream/sse`, {
      headers: authHeaders,
      signal: abort.signal,
    });
    const reader = sseRes.body!.getReader();
    let sseFrames = "";
    while (!/id: 2\nevent: stream_event\ndata: [^\n]*\n\n/.test(sseFrames)) {
      const { value, done } = await reader.read();
      if (done) throw new Error("SSE backlog ended early");
      sseFrames += new TextDecoder().decode(value);
    }

    const surfaces = [
      JSON.stringify(guestEvents),
      JSON.stringify(hostEvents),
      JSON.stringify(httpEventsBody),
      JSON.stringify(hostStateBody.events),
      mdDirect,
      mdHttp,
      sseFrames,
    ];
    for (const email of [retainedMimeEmail, liveMimeEmail]) {
      for (const surface of surfaces) {
        expect(surface).not.toContain(email);
      }
      expect(session.searchEventsForGuest(guestId, email)).toHaveLength(0);
      expect(session.searchHostPreviewEvents(email)).toHaveLength(0);
      const searchRes = await fetch(`${localUrl}/api/stream/search?q=${encodeURIComponent(email)}`, {
        headers: authHeaders,
      });
      expect(searchRes.status).toBe(200);
      const searchBody = (await searchRes.json()) as { events: unknown[] };
      expect(searchBody.events).toHaveLength(0);
    }
  } finally {
    clearTimeout(timeout);
    abort.abort();
    await sidecar.close();
  }
});

test("Astra R8-2: paginated getEvents/getHostPreviewEvents slices before PII sanitization on large retained backlogs", () => {
  const baseTs = 1_750_000_000_000;
  const totalEvents = 2000;
  const session = new SharedStreamSession({
    publisher: { kind: "codex" },
    admissionMode: "auto",
    scope: { kind: "session", cutoff: { mode: "all" } },
    disclosure: {
      level: "activity_plus_chat",
      redactPii: false,
    },
    maxBufferedEvents: 2500,
    clock: () => baseTs,
  });

  for (let i = 1; i <= totalEvents; i += 1) {
    if (i % 2 === 1) {
      session.ingest({
        id: `msg-${i}`,
        ts: baseTs + i,
        kind: "message",
        role: "assistant",
        text: `Synthetic chat ${i} contact synthetic-user-${i}@example.test`,
      });
    } else {
      session.ingest({
        id: `act-${i}`,
        ts: baseTs + i,
        kind: "tool_call",
        toolName: "shell",
        summary: `Synthetic activity ${i} contact synthetic-ops-${i}@example.test`,
      });
    }
  }

  // Enable PII redaction after ingestion so retained events contain raw synthetic emails.
  session.setDisclosure({ redactPii: true });

  const { guestId, state } = session.knock({ displayName: "Pagination Guest" });
  expect(state).toBe("approved");

  // Instrument retained events' payload text/summary getters to count exact PII scans per read.
  const retained = (session as unknown as { events: ProjectedStreamEvent[] }).events;
  expect(retained.length).toBe(totalEvents);
  const scannedSeqs = new Set<number>();
  for (const ev of retained) {
    if (ev.kind === "chat") {
      const originalText = ev.payload.text;
      Object.defineProperty(ev.payload, "text", {
        configurable: true,
        enumerable: true,
        get() {
          scannedSeqs.add(ev.seq);
          return originalText;
        },
      });
    } else if (ev.kind === "activity") {
      const originalSummary = ev.payload.summary;
      Object.defineProperty(ev.payload, "summary", {
        configurable: true,
        enumerable: true,
        get() {
          scannedSeqs.add(ev.seq);
          return originalSummary;
        },
      });
    }
  }

  // 1. Latest/tail slicing: limit: 1 (omitting afterSeq) returns only seq 2000 and scans ONLY seq 2000.
  scannedSeqs.clear();
  const latestOne = session.getRecentEventsForGuest(guestId, { limit: 1 });
  expect(latestOne).toHaveLength(1);
  expect(latestOne[0]!.seq).toBe(2000);
  expect(latestOne[0]!.kind).toBe("activity");
  if (latestOne[0]!.kind === "activity") {
    expect(latestOne[0]!.payload.summary).toContain("[REDACTED:EMAIL]");
    expect(latestOne[0]!.payload.summary).not.toContain("synthetic-ops-2000@example.test");
  }
  expect(Array.from(scannedSeqs)).toEqual([2000]);

  // 2. Forward pagination from start: afterSeq: 0, limit: 1 scans ONLY seq 1.
  scannedSeqs.clear();
  const firstOne = session.getRecentEventsForGuest(guestId, { afterSeq: 0, limit: 1 });
  expect(firstOne).toHaveLength(1);
  expect(firstOne[0]!.seq).toBe(1);
  expect(firstOne[0]!.kind).toBe("chat");
  if (firstOne[0]!.kind === "chat") {
    expect(firstOne[0]!.payload.text).toContain("[REDACTED:EMAIL]");
    expect(firstOne[0]!.payload.text).not.toContain("synthetic-user-1@example.test");
  }
  expect(Array.from(scannedSeqs)).toEqual([1]);

  // 3. Mid-stream forward pagination: afterSeq: 500, limit: 3 scans ONLY seqs 501, 502, 503.
  scannedSeqs.clear();
  const midPage = session.getRecentEventsForGuest(guestId, { afterSeq: 500, limit: 3 });
  expect(midPage.map((e) => e.seq)).toEqual([501, 502, 503]);
  for (const ev of midPage) {
    expect(JSON.stringify(ev.payload)).toContain("[REDACTED:EMAIL]");
    expect(JSON.stringify(ev.payload)).not.toContain("@example.test");
  }
  expect(Array.from(scannedSeqs).sort((a, b) => a - b)).toEqual([501, 502, 503]);

  // 4. Explicit limit: 0 scans 0 retained rows.
  scannedSeqs.clear();
  expect(session.getRecentEventsForGuest(guestId, { limit: 0 })).toEqual([]);
  expect(scannedSeqs.size).toBe(0);

  // 5. Filtered disclosure level (chat_only): skips activity rows cheaply without touching them,
  // and clones ONLY the 2 returned chat rows for both forward and tail reads (with zero redundant PII scans).
  session.setDisclosure({ level: "chat_only", redactPii: true });
  scannedSeqs.clear();
  const chatForward = session.getRecentEventsForGuest(guestId, { afterSeq: 100, limit: 2 });
  expect(chatForward.map((e) => e.seq)).toEqual([101, 103]);
  expect(Array.from(scannedSeqs).sort((a, b) => a - b)).toEqual([101, 103]);
  for (const ev of chatForward) {
    expect(ev.kind).toBe("chat");
    if (ev.kind === "chat") {
      expect(ev.payload.text).toContain("[REDACTED:EMAIL]");
      expect(ev.payload.text).not.toContain("@example.test");
    }
  }

  scannedSeqs.clear();
  const chatLatest = session.getRecentEventsForGuest(guestId, { limit: 2 });
  expect(chatLatest.map((e) => e.seq)).toEqual([1997, 1999]);
  expect(Array.from(scannedSeqs).sort((a, b) => a - b)).toEqual([1997, 1999]);
  for (const ev of chatLatest) {
    expect(ev.kind).toBe("chat");
    if (ev.kind === "chat") {
      expect(ev.payload.text).toContain("[REDACTED:EMAIL]");
      expect(ev.payload.text).not.toContain("@example.test");
    }
  }
});

test("Astra R21-1: repeated guest history and search reads reuse scrubbed retained views without re-invoking scrubPii", () => {
  const baseTs = 1_750_100_000_000;
  const longDottedId = `${"seg.".repeat(30_000)}tail`;
  const session = new SharedStreamSession({
    publisher: { kind: "codex" },
    admissionMode: "auto",
    scope: { kind: "session", cutoff: { mode: "all" } },
    disclosure: {
      level: "activity_plus_chat",
      redactPii: true,
    },
    clock: () => baseTs,
  });

  // Ingest synthetic events covering chat, activity, file_change, goal_update, and subagent_summary.
  session.ingest({
    id: "goal-r21",
    ts: baseTs + 1,
    kind: "goal_update",
    goal: "Track synthetic-owner@example.test progress",
  });
  session.ingest({
    id: "msg-r21",
    ts: baseTs + 2,
    kind: "message",
    role: "assistant",
    text: `Identifier ${longDottedId} for synthetic-guest@example.test`,
  });
  session.ingest({
    id: "tool-r21",
    ts: baseTs + 3,
    kind: "tool_call",
    toolName: "shell",
    summary: `Checked ${longDottedId} and synthetic-ops@example.test`,
    rawStdout: "raw-stdout-hidden",
  });
  session.ingest({
    id: "file-r21",
    ts: baseTs + 4,
    kind: "file_change",
    filePath: "src/synthetic.ts",
    changeType: "modify",
    diffSummary: "Updated handler for synthetic-dev@example.test",
    rawFileContent: "raw-file-hidden",
  });
  session.ingest({
    id: "sub-r21",
    ts: baseTs + 5,
    kind: "subagent_event",
    parentEventId: "msg-r21",
    childId: "child-r21",
    title: "Worker for synthetic-sub@example.test",
    status: "done",
    summary: `Done ${longDottedId}`,
    rawTranscript: "hidden-transcript",
    rawToolLog: "hidden-tool-log",
  });

  const guestA = session.knock({ displayName: "Guest A" }).guestId;
  const guestB = session.knock({ displayName: "Guest B" }).guestId;
  const guestC = session.knock({ displayName: "Guest C" }).guestId;

  const scrubSpy = spyOn(scrubber, "scrubPii");
  try {
    // Sanity check: standalone sanitizeProjectedEventForDisclosure without alreadyPiiScrubbed DOES call scrubPii.
    const unscrubbedStandalone: ProjectedStreamEvent = {
      seq: 99,
      id: "standalone-unscrubbed",
      ts: baseTs,
      kind: "chat",
      payload: {
        role: "assistant",
        speaker: { name: "bot", kind: "agent" },
        text: "Direct check synthetic-standalone@example.test",
      },
      redactions: { count: 0, categories: [] },
    };
    const standaloneSanitized = sanitizeProjectedEventForDisclosure(
      unscrubbedStandalone,
      session.getStream().disclosure,
    );
    expect(scrubSpy.mock.calls.length).toBeGreaterThan(0);
    expect(standaloneSanitized.kind === "chat" && standaloneSanitized.payload.text).toContain("[REDACTED:EMAIL]");

    scrubSpy.mockClear();

    // Multiple guests repeatedly reading history and searching at the same disclosure revision
    // MUST NOT invoke scrubPii again, and must complete quickly even with long dotted identifiers.
    const t0 = performance.now();
    for (const guestId of [guestA, guestB, guestC]) {
      const page1 = session.getRecentEventsForGuest(guestId, { afterSeq: 0, limit: 10 });
      const page2 = session.getRecentEventsForGuest(guestId, { limit: 10 });
      const hits = session.searchEventsForGuest(guestId, "tail");
      const segHits = session.searchEventsForGuest(guestId, "seg.");
      expect(page1).toHaveLength(5);
      expect(page2).toHaveLength(5);
      // subagent_summary.payload.summary is truncated post-redaction to 220 chars,
      // so "tail" matches chat + activity while "seg." matches all three events.
      expect(hits).toHaveLength(2);
      expect(segHits).toHaveLength(3);
      for (const ev of page1) {
        const serialized = JSON.stringify(ev);
        expect(serialized).not.toContain("@example.test");
      }
      expect(page1[1]!.kind === "chat" && page1[1]!.payload.text).toContain("[REDACTED:EMAIL]");
      expect(page1[1]!.kind === "chat" && page1[1]!.payload.text).toContain(longDottedId);
      expect(
        page1[4]!.kind === "subagent_summary" &&
          typeof page1[4]!.payload.summary === "string" &&
          page1[4]!.payload.summary.length <= 220 &&
          page1[4]!.payload.summary.endsWith("..."),
      ).toBe(true);
    }
    const elapsedMs = performance.now() - t0;

    expect(scrubSpy.mock.calls.length).toBe(0);
    expect(elapsedMs).toBeLessThan(250);

    // Also verify redactPii: false -> true path: rescrubRetainedState scrubs once on toggle,
    // and subsequent guest history/search reads do NOT re-invoke scrubPii.
    session.setDisclosure({ redactPii: false });
    session.ingest({
      id: "msg-r21-late",
      ts: baseTs + 6,
      kind: "message",
      role: "assistant",
      text: `Late ${longDottedId} synthetic-late@example.test`,
    });
    session.setDisclosure({ redactPii: true });
    scrubSpy.mockClear();

    for (const guestId of [guestA, guestB]) {
      const all = session.getRecentEventsForGuest(guestId, { afterSeq: 0, limit: 20 });
      const found = session.searchEventsForGuest(guestId, "late");
      expect(all).toHaveLength(6);
      expect(found).toHaveLength(1);
      expect(JSON.stringify(all)).not.toContain("@example.test");
      expect(found[0]!.kind === "chat" && found[0]!.payload.text).toContain("[REDACTED:EMAIL]");
    }
    expect(scrubSpy.mock.calls.length).toBe(0);
  } finally {
    scrubSpy.mockRestore();
  }
});

test("Astra R22-3: mutating returned host preview or guest events cannot corrupt cached sanitized views seen by subsequent reads without redundant scrubPii", () => {
  const baseTs = 1_750_200_000_000;
  const session = new SharedStreamSession({
    publisher: { kind: "codex" },
    admissionMode: "auto",
    scope: { kind: "session", cutoff: { mode: "all" } },
    disclosure: {
      level: "activity_plus_chat",
      redactPii: true,
      includeRawStdout: false,
      includeRawFileContent: false,
      includeSubagentLogs: false,
      attachmentPolicy: "per_item_approve",
    },
    clock: () => baseTs,
  });

  session.ingest({
    id: "tool-iso",
    ts: baseTs + 1,
    kind: "tool_call",
    toolName: "shell",
    summary: "Original tool summary for synthetic-ops@example.test",
    rawStdout: "hidden-stdout",
  });
  session.ingest({
    id: "chat-iso",
    ts: baseTs + 2,
    kind: "message",
    role: "assistant",
    speaker: { name: "OriginalBot", kind: "agent", id: "bot-1" },
    text: "Original chat text for synthetic-guest@example.test",
    attachments: [
      {
        id: "att-iso-1",
        name: "original.txt",
        summary: "Original attachment summary",
        mimeType: "text/plain",
        kind: "file",
        dataBase64: Buffer.from("synthetic-payload").toString("base64"),
      },
    ],
  });
  session.ingest({
    id: "file-iso",
    ts: baseTs + 3,
    kind: "file_change",
    filePath: "src/original.ts",
    changeType: "modify",
    diffSummary: "Original diff summary",
    rawFileContent: "hidden-file-content",
  });
  session.ingest({
    id: "sub-iso",
    ts: baseTs + 4,
    kind: "subagent_event",
    parentEventId: "chat-iso",
    childId: "child-iso",
    title: "Original Worker",
    status: "done",
    touchedFiles: ["src/original.ts"],
    summary: "Original subagent summary",
    rawTranscript: "hidden-transcript",
    rawToolLog: "hidden-tool-log",
  });
  session.ingest({
    id: "goal-iso",
    ts: baseTs + 5,
    kind: "goal_update",
    goal: "Original goal text",
  });

  const { guestId } = session.knock({ displayName: "Guest Isolation" });
  const scrubSpy = spyOn(scrubber, "scrubPii");
  try {
    scrubSpy.mockClear();

    const hostEvents = session.getHostPreviewEvents({ afterSeq: 0, limit: 20 });
    expect(hostEvents).toHaveLength(5);

    // Mutate every event and nested object/array returned to the caller.
    const toolEv = hostEvents[0]!;
    expect(toolEv.kind).toBe("activity");
    if (toolEv.kind === "activity") {
      toolEv.payload.summary = "MUTATED_TOOL_SUMMARY";
      toolEv.payload.suppressedFields.push("rawFileContent");
    }
    toolEv.redactions.count = 999;
    toolEv.redactions.categories.push("api_key");

    const chatEv = hostEvents[1]!;
    expect(chatEv.kind).toBe("chat");
    if (chatEv.kind === "chat") {
      chatEv.payload.text = "MUTATED_CHAT_TEXT";
      chatEv.payload.speaker.name = "MUTATED_SPEAKER";
      chatEv.payload.attachments![0]!.name = "mutated.txt";
      chatEv.payload.attachments![0]!.summary = "MUTATED_ATT_SUMMARY";
      chatEv.payload.attachments!.push({
        id: "injected",
        name: "injected.txt",
        mimeType: "text/plain",
        kind: "file",
        shared: true,
      });
    }

    const fileEv = hostEvents[2]!;
    expect(fileEv.kind).toBe("file_change");
    if (fileEv.kind === "file_change") {
      fileEv.payload.diffSummary = "MUTATED_DIFF_SUMMARY";
      fileEv.payload.suppressedFields.push("rawFileContent");
    }

    const subEv = hostEvents[3]!;
    expect(subEv.kind).toBe("subagent_summary");
    if (subEv.kind === "subagent_summary") {
      subEv.payload.summary = "MUTATED_SUB_SUMMARY";
      subEv.payload.touchedFiles.push("src/injected.ts");
    }

    const goalEv = hostEvents[4]!;
    expect(goalEv.kind).toBe("goal_update");
    if (goalEv.kind === "goal_update") {
      goalEv.payload.goal = "MUTATED_GOAL";
    }

    // Mutate a search result too.
    const searchHits = session.searchHostPreviewEvents("Original tool summary");
    expect(searchHits).toHaveLength(1);
    if (searchHits[0]!.kind === "activity") {
      searchHits[0]!.payload.summary = "MUTATED_SEARCH_HIT";
    }

    // Subsequent guest history and search reads MUST still see the original unmodified sanitized events
    // AND must NOT re-invoke scrubPii.
    const guestHistory = session.getRecentEventsForGuest(guestId, { afterSeq: 0, limit: 20 });
    expect(guestHistory).toHaveLength(5);

    const gTool = guestHistory[0]!;
    expect(gTool.kind).toBe("activity");
    if (gTool.kind === "activity") {
      expect(gTool.payload.summary).toContain("Original tool summary");
      expect(gTool.payload.summary).toContain("[REDACTED:EMAIL]");
      expect(gTool.payload.summary).not.toContain("MUTATED");
      expect(gTool.payload.suppressedFields).toEqual(["rawStdout"]);
    }
    expect(gTool.redactions.count).not.toBe(999);
    expect(gTool.redactions.categories).not.toContain("api_key");

    const gChat = guestHistory[1]!;
    expect(gChat.kind).toBe("chat");
    if (gChat.kind === "chat") {
      expect(gChat.payload.text).toContain("Original chat text");
      expect(gChat.payload.text).toContain("[REDACTED:EMAIL]");
      expect(gChat.payload.speaker.name).toBe("OriginalBot");
      expect(gChat.payload.attachments).toHaveLength(1);
      expect(gChat.payload.attachments![0]!.name).toBe("original.txt");
      expect(gChat.payload.attachments![0]!.summary).toBe("Original attachment summary");
    }

    const gFile = guestHistory[2]!;
    expect(gFile.kind).toBe("file_change");
    if (gFile.kind === "file_change") {
      expect(gFile.payload.diffSummary).toBe("Original diff summary");
      expect(gFile.payload.suppressedFields).toEqual(["rawFileContent"]);
    }

    const gSub = guestHistory[3]!;
    expect(gSub.kind).toBe("subagent_summary");
    if (gSub.kind === "subagent_summary") {
      expect(gSub.payload.summary).toBe("Original subagent summary");
      expect(gSub.payload.touchedFiles).toEqual(["src/original.ts"]);
      expect(gSub.payload.logsHidden).toBe(true);
    }

    const gGoal = guestHistory[4]!;
    expect(gGoal.kind).toBe("goal_update");
    if (gGoal.kind === "goal_update") {
      expect(gGoal.payload.goal).toBe("Original goal text");
    }

    expect(session.searchEventsForGuest(guestId, "MUTATED")).toHaveLength(0);
    expect(session.searchEventsForGuest(guestId, "Original tool summary")).toHaveLength(1);
    expect(session.searchEventsForGuest(guestId, "Original attachment summary")).toHaveLength(1);
    expect(session.searchEventsForGuest(guestId, "Original diff summary")).toHaveLength(1);
    expect(session.searchEventsForGuest(guestId, "Original subagent summary")).toHaveLength(1);
    expect(session.searchEventsForGuest(guestId, "Original goal text")).toHaveLength(1);

    // Zero redundant PII rescans across all host/guest reads and searches.
    expect(scrubSpy.mock.calls.length).toBe(0);
  } finally {
    scrubSpy.mockRestore();
  }
});

test("mutating ingest() return values or live listener events cannot corrupt retained events, peer listeners, or afterSeq cursor binary search", () => {
  const baseTs = 1_750_210_000_000;
  const session = new SharedStreamSession({
    publisher: { kind: "codex" },
    admissionMode: "auto",
    scope: { kind: "session", cutoff: { mode: "all" } },
    disclosure: {
      level: "activity_plus_chat",
      redactPii: true,
      includeRawStdout: false,
      includeRawFileContent: false,
      includeSubagentLogs: false,
      attachmentPolicy: "per_item_approve",
    },
    clock: () => baseTs,
  });

  const guest1 = session.knock({ displayName: "Live Mutator" });
  const guest2 = session.knock({ displayName: "Live Observer" });

  const observerSeen: Array<{ seq: number; kind: string; textOrSummary: string; attachmentCount?: number }> = [];

  // Listener 1 mutates every delivered event in place, including resetting seq to 0 to attack binary search.
  session.subscribeGuest(guest1.guestId, (ev) => {
    ev.seq = 0;
    ev.redactions.count = 777;
    ev.redactions.categories.push("api_key");
    if (ev.kind === "chat") {
      ev.payload.text = "LISTENER_MUTATED_CHAT";
      ev.payload.speaker.name = "LISTENER_MUTATED_SPEAKER";
      if (ev.payload.attachments?.[0]) {
        ev.payload.attachments[0].name = "listener-mutated.txt";
        ev.payload.attachments[0].shared = true;
        ev.payload.attachments[0].url = "/api/stream/attachments/forged";
      }
      ev.payload.attachments?.push({
        id: "listener-injected",
        name: "injected.txt",
        mimeType: "text/plain",
        kind: "file",
        shared: true,
      });
    } else if (ev.kind === "activity") {
      ev.payload.summary = "LISTENER_MUTATED_ACTIVITY";
      ev.payload.suppressedFields.push("rawFileContent");
    } else if (ev.kind === "goal_update") {
      ev.payload.goal = "LISTENER_MUTATED_GOAL";
    }
  });

  // Listener 2 observes delivered events after Listener 1 has run and must see untouched copies.
  session.subscribeGuest(guest2.guestId, (ev) => {
    observerSeen.push({
      seq: ev.seq,
      kind: ev.kind,
      textOrSummary:
        ev.kind === "chat"
          ? ev.payload.text
          : ev.kind === "activity"
            ? ev.payload.summary
            : ev.kind === "goal_update"
              ? ev.payload.goal
              : ev.id,
      attachmentCount: ev.kind === "chat" ? ev.payload.attachments?.length : undefined,
    });
  });

  // Ingest 3 events: mutate seq=0 on the middle event (and all returned events) to verify
  // the sorted-seq invariant assumed by binary search in getHostPreviewEvents({ afterSeq: 0 }).
  const r1 = session.ingest({
    id: "live-chat-1",
    ts: baseTs + 1,
    kind: "message",
    role: "assistant",
    speaker: { name: "SynthAgent", kind: "agent", id: "agent-1" },
    text: "First untouched message",
  });
  expect(r1.status).toBe("emitted");
  if (r1.status === "emitted") {
    expect(r1.event.seq).toBe(1);
    expect(r1.event.kind === "chat" && r1.event.payload.text).toBe("First untouched message");
    r1.event.seq = 999;
    if (r1.event.kind === "chat") {
      r1.event.payload.text = "CALLER_MUTATED_1";
      r1.event.payload.speaker.name = "CALLER_MUTATED_SPEAKER";
    }
  }

  const r2 = session.ingest({
    id: "live-chat-2",
    ts: baseTs + 2,
    kind: "message",
    role: "assistant",
    speaker: { name: "SynthAgent", kind: "agent", id: "agent-1" },
    text: "Second untouched message",
    attachments: [
      {
        id: "att-live-2",
        name: "note.txt",
        summary: "Synthetic note",
        mimeType: "text/plain",
        kind: "file",
        dataBase64: Buffer.from("synthetic-live-bytes").toString("base64"),
      },
    ],
  });
  expect(r2.status).toBe("emitted");
  if (r2.status === "emitted") {
    expect(r2.event.seq).toBe(2);
    expect(r2.event.kind === "chat" && r2.event.payload.text).toBe("Second untouched message");
    // Setting the middle retained event's seq to 0 would make binary search for afterSeq: 0
    // skip seq 1 and seq 2 if ingest() returned the retained object directly.
    r2.event.seq = 0;
    if (r2.event.kind === "chat") {
      r2.event.payload.text = "CALLER_MUTATED_2";
      r2.event.payload.attachments![0]!.shared = true;
      r2.event.payload.attachments![0]!.url = "/api/stream/attachments/forged-caller";
    }
  }

  const r3 = session.ingest({
    id: "live-act-3",
    ts: baseTs + 3,
    kind: "tool_call",
    toolName: "shell",
    summary: "Third untouched activity",
    rawStdout: "hidden-live-stdout",
  });
  expect(r3.status).toBe("emitted");
  if (r3.status === "emitted") {
    expect(r3.event.seq).toBe(3);
    expect(r3.event.kind === "activity" && r3.event.payload.summary).toBe("Third untouched activity");
    r3.event.seq = -5;
    if (r3.event.kind === "activity") {
      r3.event.payload.summary = "CALLER_MUTATED_3";
      r3.event.payload.suppressedFields.push("rawFileContent");
    }
  }

  // Listener 2 saw every event completely untouched despite Listener 1 mutating in place.
  expect(observerSeen).toEqual([
    { seq: 1, kind: "chat", textOrSummary: "First untouched message", attachmentCount: undefined },
    { seq: 2, kind: "chat", textOrSummary: "Second untouched message", attachmentCount: 1 },
    { seq: 3, kind: "activity", textOrSummary: "Third untouched activity", attachmentCount: undefined },
  ]);

  // Cursor binary search ({ afterSeq: 0 }) and guest history reads return ALL 3 untouched events in order.
  const hostAfterZero = session.getHostPreviewEvents({ afterSeq: 0, limit: 20 });
  expect(hostAfterZero.map((e) => e.seq)).toEqual([1, 2, 3]);
  const guestAfterZero = session.getRecentEventsForGuest(guest2.guestId, { afterSeq: 0, limit: 20 });
  expect(guestAfterZero.map((e) => e.seq)).toEqual([1, 2, 3]);
  expect(session.getRecentEventsForGuest(guest2.guestId, { afterSeq: 1, limit: 20 }).map((e) => e.seq)).toEqual([2, 3]);

  const ev1 = guestAfterZero[0]!;
  expect(ev1.kind === "chat" && ev1.payload.text).toBe("First untouched message");
  expect(ev1.kind === "chat" && ev1.payload.speaker.name).toBe("SynthAgent");
  expect(ev1.redactions.count).not.toBe(777);

  const ev2 = guestAfterZero[1]!;
  expect(ev2.kind).toBe("chat");
  if (ev2.kind === "chat") {
    expect(ev2.payload.text).toBe("Second untouched message");
    expect(ev2.payload.attachments).toHaveLength(1);
    expect(ev2.payload.attachments![0]!.name).toBe("note.txt");
    expect(ev2.payload.attachments![0]!.shared).toBe(false);
    expect(ev2.payload.attachments![0]!.url).toBeUndefined();
  }

  const ev3 = guestAfterZero[2]!;
  expect(ev3.kind).toBe("activity");
  if (ev3.kind === "activity") {
    expect(ev3.payload.summary).toBe("Third untouched activity");
    expect(ev3.payload.suppressedFields).toEqual(["rawStdout"]);
  }

  expect(session.searchEventsForGuest(guest2.guestId, "MUTATED")).toHaveLength(0);
  expect(session.searchEventsForGuest(guest2.guestId, "First untouched message")).toHaveLength(1);
});
