import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  statSync,
  truncateSync,
  utimesSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PeekfeedLauncherServer, type ActiveShareSummary } from "../src/server/launcher.ts";
import { renderLauncherPickerHtml } from "../src/web/picker-ui.ts";

let root: string;
let workspaceDir: string;
let claudeDir: string;
let launcher: PeekfeedLauncherServer | undefined;

function claudeRecord(cwd: string, uuid: string, text: string) {
  return { type: "assistant", uuid, cwd, timestamp: 1_700_000_000_000, message: { content: text } };
}

function writeJsonl(path: string, ...records: unknown[]): string {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, records.map((r) => JSON.stringify(r) + "\n").join(""));
  utimesSync(path, Date.now() / 1000, Date.now() / 1000);
  return path;
}

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "peekfeed-preview-digest-"));
  workspaceDir = join(root, "repo-alpha");
  claudeDir = join(root, "claude-projects");
  mkdirSync(join(workspaceDir, ".git"), { recursive: true });
});

afterEach(async () => {
  try {
    await launcher?.close();
  } finally {
    launcher = undefined;
    rmSync(root, { recursive: true, force: true });
  }
});

async function setup(
  sessPath: string,
  options: { beforeLiveTailerStart?: () => void } = {},
) {
  void sessPath;
  launcher = new PeekfeedLauncherServer({
    workspaceDir,
    discoverOptions: {
      workspaceDir,
      claudeProjectsDir: claudeDir,
      codexSessionsDir: join(root, "codex-absent"),
      genericDirs: [],
      includeDefaultAgentDirs: false,
    },
    consentConfigDir: join(root, "config", "peekfeed"),
    controlFilePath: join(root, "runtime", "peekfeed", "launcher.json"),
    renderHtml: renderLauncherPickerHtml,
    tunnelBinaryPath: join(root, "absent-cloudflared"),
    verifyRetryDelayMs: 10,
    beforeLiveTailerStart: options.beforeLiveTailerStart,
  });
  const started = await launcher.start();
  const bs = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: started.localUrl, "Sec-Fetch-Site": "same-origin" },
    body: JSON.stringify({ bootstrap: started.bootstrapToken }),
  });
  expect(bs.status).toBe(200);
  const { sessionBearer } = (await bs.json()) as { sessionBearer: string };
  const getHeaders = { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" };
  const postHeaders = {
    ...getHeaders,
    "Content-Type": "application/json",
    Origin: started.localUrl,
  };
  const { sessions } = (await (
    await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
  ).json()) as { sessions: Array<{ pin: string }> };
  const pin = sessions[0]!.pin;
  const preview = (await (
    await fetch(`${started.localUrl}/api/launcher/preview`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({ pin, disclosure: "activity_plus_chat" }),
    })
  ).json()) as { previewId: string; maxByteOffset: number; maxEventCount: number };
  const start = () =>
    fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin },
        admissionMode: "auto",
        shareAll: true,
        previewId: preview.previewId,
      }),
    });
  return { started, getHeaders, preview, start };
}

describe("preview SHA-256 content binding", () => {
  test("same-length in-place rewrite of previewed bytes is rejected with 409 preview_mismatch and publishes nothing", async () => {
    const sessPath = writeJsonl(
      join(claudeDir, "proj", "digest-sess.jsonl"),
      claudeRecord(workspaceDir, "msg-1", "AAAA previewed message"),
      claudeRecord(workspaceDir, "msg-2", "BBBB previewed message"),
    );
    const { started, getHeaders, preview, start } = await setup(sessPath);
    expect(preview.maxEventCount).toBe(2);

    const before = statSync(sessPath);
    const original = readFileSync(sessPath, "utf8");
    const replaced = original.replace("AAAA previewed message", "ZZZZ replaced__message");
    expect(replaced).not.toBe(original);
    expect(Buffer.byteLength(replaced)).toBe(Buffer.byteLength(original));
    const fd = openSync(sessPath, "r+"); // in place: preserves inode
    try {
      writeSync(fd, replaced, 0, "utf8");
    } finally {
      closeSync(fd);
    }
    const after = statSync(sessPath);
    expect(after.ino).toBe(before.ino);
    expect(after.size).toBe(before.size);
    expect(preview.maxByteOffset).toBe(after.size);

    const res = await start();
    expect(res.status).toBe(409);
    expect(JSON.stringify(await res.json())).toContain("preview_mismatch");

    const active = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
    ).json()) as { active: boolean };
    expect(active.active).toBe(false);
  });

  test("appends strictly beyond maxByteOffset keep the verified prefix valid and only the previewed prefix is ingested", async () => {
    const sessPath = writeJsonl(
      join(claudeDir, "proj", "digest-append.jsonl"),
      claudeRecord(workspaceDir, "msg-1", "First previewed message"),
      claudeRecord(workspaceDir, "msg-2", "Second previewed message"),
    );
    const { preview, start } = await setup(sessPath);

    appendFileSync(
      sessPath,
      JSON.stringify(claudeRecord(workspaceDir, "msg-3", "Appended after preview")) + "\n",
    );
    expect(statSync(sessPath).size).toBeGreaterThan(preview.maxByteOffset);

    const res = await start();
    expect(res.status).toBe(200);
    const share = (await res.json()) as ActiveShareSummary;

    const { guestToken } = (await (
      await fetch(`${share.localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "Guest" }),
      })
    ).json()) as { guestToken: string };
    const { events } = (await (
      await fetch(`${share.localUrl}/api/stream/events`, {
        headers: { Authorization: `Bearer ${guestToken}` },
      })
    ).json()) as { events: Array<{ payload: { text?: string } }> };
    const texts = events.map((e) => e.payload.text ?? "");
    expect(texts).toContain("First previewed message");
    expect(texts).toContain("Second previewed message");
  });

  test("same-inode truncation staying >= preview offset between digest verification and live tailer startup is rejected and publishes nothing", async () => {
    const sessPath = writeJsonl(
      join(claudeDir, "proj", "digest-handoff-trunc.jsonl"),
      claudeRecord(workspaceDir, "msg-1", "First previewed message"),
      claudeRecord(workspaceDir, "msg-2", "Second previewed message"),
    );
    let injectedTruncate = false;
    let previewMaxByteOffset = 0;
    const { started, getHeaders, preview, start } = await setup(sessPath, {
      beforeLiveTailerStart: () => {
        injectedTruncate = true;
        // Truncate strictly below verifiedInfo.size while staying >= preview.maxByteOffset
        // and preserving the exact same inode and intact [0, preview.maxByteOffset) prefix.
        truncateSync(sessPath, previewMaxByteOffset + 16);
      },
    });
    previewMaxByteOffset = preview.maxByteOffset;

    const beforeAppend = statSync(sessPath, { bigint: true });
    appendFileSync(
      sessPath,
      JSON.stringify(claudeRecord(workspaceDir, "msg-3", "Appended beyond preview before start")) +
        "\n",
    );
    const afterAppend = statSync(sessPath, { bigint: true });
    expect(afterAppend.ino).toBe(beforeAppend.ino);
    expect(Number(afterAppend.size)).toBeGreaterThan(previewMaxByteOffset + 16);

    const res = await start();
    expect(injectedTruncate).toBe(true);
    expect(res.status).toBe(409);
    expect(JSON.stringify(await res.json())).toContain("source_shrunk");

    const afterTruncate = statSync(sessPath, { bigint: true });
    expect(afterTruncate.ino).toBe(beforeAppend.ino);
    expect(Number(afterTruncate.size)).toBe(previewMaxByteOffset + 16);

    const active = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
    ).json()) as { active: boolean };
    expect(active.active).toBe(false);
  });

  test("same-inode rewrite of previewed prefix between digest verification and live tailer startup is rejected and publishes nothing", async () => {
    const sessPath = writeJsonl(
      join(claudeDir, "proj", "digest-handoff-rewrite.jsonl"),
      claudeRecord(workspaceDir, "msg-1", "AAAA previewed message"),
      claudeRecord(workspaceDir, "msg-2", "BBBB previewed message"),
    );
    const before = statSync(sessPath, { bigint: true });
    const original = readFileSync(sessPath, "utf8");
    const rewritten = original.replace("AAAA previewed message", "ZZZZ rewritten_message");
    expect(rewritten).not.toBe(original);
    expect(Buffer.byteLength(rewritten)).toBe(Buffer.byteLength(original));

    let injectedRewrite = false;
    const { started, getHeaders, preview, start } = await setup(sessPath, {
      beforeLiveTailerStart: () => {
        injectedRewrite = true;
        const fd = openSync(sessPath, "r+"); // in-place rewrite: preserves inode and size
        try {
          writeSync(fd, rewritten, 0, "utf8");
        } finally {
          closeSync(fd);
        }
      },
    });
    expect(preview.maxByteOffset).toBe(Buffer.byteLength(original));

    const res = await start();
    expect(injectedRewrite).toBe(true);
    expect(res.status).toBe(409);
    expect(JSON.stringify(await res.json())).toContain("preview_mismatch");

    const after = statSync(sessPath, { bigint: true });
    expect(after.ino).toBe(before.ino);
    expect(after.size).toBe(before.size);

    const active = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
    ).json()) as { active: boolean };
    expect(active.active).toBe(false);
  });
});
