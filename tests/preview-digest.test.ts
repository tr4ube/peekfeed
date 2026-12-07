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
import { DirectoryConsentStore } from "../src/adapters/consents.ts";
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
  mkdirSync(workspaceDir, { mode: 0o755 });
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
  options: {
    beforeLiveTailerStart?: () => void;
    beforePreviewRead?: () => void;
    beforePreviewPostReadCheck?: () => void;
    beforePreviewAntigravityVerify?: () => void;
    antigravityBrainDir?: string;
    skipPreview?: boolean;
  } = {},
) {
  void sessPath;
  const consentHomeDir = join(root, "home");
  mkdirSync(consentHomeDir, { recursive: true });
  const consentConfigDir = join(root, "config", "peekfeed");
  const consentStore = new DirectoryConsentStore({
    configDir: consentConfigDir,
    homeDir: consentHomeDir,
  });
  if (options.antigravityBrainDir) {
    consentStore.grant("antigravity", options.antigravityBrainDir);
  }
  launcher = new PeekfeedLauncherServer({
    workspaceDir,
    discoverOptions: {
      workspaceDir,
      homeDir: consentHomeDir,
      claudeProjectsDir: options.antigravityBrainDir ? join(root, "claude-absent") : claudeDir,
      codexSessionsDir: join(root, "codex-absent"),
      antigravityBrainDir: options.antigravityBrainDir,
      genericDirs: [],
      includeDefaultAgentDirs: false,
    },
    consentStore,
    consentConfigDir,
    controlFilePath: join(root, "runtime", "peekfeed", "launcher.json"),
    renderHtml: renderLauncherPickerHtml,
    tunnelBinaryPath: join(root, "absent-cloudflared"),
    verifyRetryDelayMs: 10,
    beforeLiveTailerStart: options.beforeLiveTailerStart,
    beforePreviewRead: options.beforePreviewRead,
    beforePreviewPostReadCheck: options.beforePreviewPostReadCheck,
    beforePreviewAntigravityVerify: options.beforePreviewAntigravityVerify,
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
  const requestPreview = () =>
    fetch(`${started.localUrl}/api/launcher/preview`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({ pin, disclosure: "activity_plus_chat" }),
    });
  let preview = { previewId: "", maxByteOffset: 0, maxEventCount: 0 };
  if (!options.skipPreview) {
    const previewRes = await requestPreview();
    expect(previewRes.status).toBe(200);
    preview = (await previewRes.json()) as { previewId: string; maxByteOffset: number; maxEventCount: number };
  }
  const start = (overridePreviewId?: string) =>
    fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin },
        admissionMode: "auto",
        shareAll: true,
        previewId: overridePreviewId ?? preview.previewId,
      }),
    });
  return { started, getHeaders, postHeaders, pin, preview, requestPreview, start };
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

  test("Astra PR25 Final Finding 4a: shrink causing a short read or post-read shrink during preview is rejected with 409 source_shrunk", async () => {
    const sessPath = writeJsonl(
      join(claudeDir, "proj", "preview-short-read.jsonl"),
      claudeRecord(workspaceDir, "msg-1", "First previewed message"),
      claudeRecord(workspaceDir, "msg-2", "Second previewed message"),
    );
    const initialSize = statSync(sessPath).size;

    // 1. Truncate right before readBoundedFromOpenFd so the read comes up short.
    let shortReadInjected = false;
    const { requestPreview: requestShortRead } = await setup(sessPath, {
      skipPreview: true,
      beforePreviewRead: () => {
        shortReadInjected = true;
        truncateSync(sessPath, Math.max(1, initialSize - 32));
      },
    });
    const shortReadRes = await requestShortRead();
    expect(shortReadInjected).toBe(true);
    expect(shortReadRes.status).toBe(409);
    expect(JSON.stringify(await shortReadRes.json())).toContain("source_shrunk");

    // 2. Truncate after readBoundedFromOpenFd completes but before post-read fstatSync.
    await launcher?.close();
    launcher = undefined;
    writeJsonl(
      sessPath,
      claudeRecord(workspaceDir, "msg-1", "First previewed message"),
      claudeRecord(workspaceDir, "msg-2", "Second previewed message"),
    );
    const fullSize2 = statSync(sessPath).size;
    let postReadShrinkInjected = false;
    const { requestPreview: requestPostShrink } = await setup(sessPath, {
      skipPreview: true,
      beforePreviewPostReadCheck: () => {
        postReadShrinkInjected = true;
        truncateSync(sessPath, Math.max(1, fullSize2 - 24));
      },
    });
    const postShrinkRes = await requestPostShrink();
    expect(postReadShrinkInjected).toBe(true);
    expect(postShrinkRes.status).toBe(409);
    expect(JSON.stringify(await postShrinkRes.json())).toContain("source_shrunk");
  });

  test("Astra PR25 Final Finding 4b: growth observed during preview is stored as observedByteLength and rejects shrink back to previewed prefix at shareAll startup (Claude and Antigravity)", async () => {
    // 1. Claude transcript grows between preview read and post-read fstat, then shrinks back to
    //    exact preview.maxByteOffset (keeping intact SHA-256 prefix) before shareAll startup.
    const claudePath = writeJsonl(
      join(claudeDir, "proj", "preview-growth-shrink.jsonl"),
      claudeRecord(workspaceDir, "msg-1", "First previewed message"),
      claudeRecord(workspaceDir, "msg-2", "Second previewed message"),
    );
    const appendedClaude =
      JSON.stringify(claudeRecord(workspaceDir, "msg-3", "Appended during preview post-read")) + "\n";
    let claudeGrew = false;
    const { started: claudeStarted, getHeaders: claudeGetHeaders, preview: claudePreview, start: startClaude } =
      await setup(claudePath, {
        beforePreviewPostReadCheck: () => {
          claudeGrew = true;
          appendFileSync(claudePath, appendedClaude);
        },
      });
    expect(claudeGrew).toBe(true);
    const grownClaudeSize = statSync(claudePath).size;
    expect(grownClaudeSize).toBeGreaterThan(claudePreview.maxByteOffset);

    // Shrink back to exact preview.maxByteOffset: previewed prefix bytes and SHA-256 are 100% intact,
    // but the file shrank below the size observed during preview!
    truncateSync(claudePath, claudePreview.maxByteOffset);
    expect(statSync(claudePath).size).toBe(claudePreview.maxByteOffset);

    const claudeStartRes = await startClaude();
    expect(claudeStartRes.status).toBe(409);
    expect(JSON.stringify(await claudeStartRes.json())).toContain("source_shrunk");
    const claudeActive = (await (
      await fetch(`${claudeStarted.localUrl}/api/launcher/active`, { headers: claudeGetHeaders })
    ).json()) as { active: boolean };
    expect(claudeActive.active).toBe(false);

    // 2. Antigravity transcript: final verifyAntigravitySourceOnDisk() shrink rejects preview,
    //    and final verifyAntigravitySourceOnDisk() growth is carried into shareAll & JsonlFileTailer!
    await launcher?.close();
    launcher = undefined;
    const brainDir = join(root, "agy-brain");
    const agyPath = join(brainDir, "sess-agy", ".system_generated", "logs", "transcript.jsonl");
    const wsReadme = join(workspaceDir, "README.md");
    writeFileSync(wsReadme, "# synthetic workspace\n", "utf8");
    const agyRec = (step: number, text: string) => ({
      step_index: step,
      type: "PLANNER_RESPONSE",
      content: text,
      tool_calls: [{ name: "read_file", args: { Path: wsReadme } }],
    });
    writeJsonl(agyPath, agyRec(1, "Initial Agy step"), agyRec(2, "Second Agy step"));
    const agyBaseSize = statSync(agyPath).size;

    // 2a. Shrink right before final Antigravity disk verification in preview -> 409 source_shrunk.
    let agyPreviewShrinkInjected = false;
    const { requestPreview: reqAgyShrink } = await setup(agyPath, {
      antigravityBrainDir: brainDir,
      skipPreview: true,
      beforePreviewAntigravityVerify: () => {
        agyPreviewShrinkInjected = true;
        truncateSync(agyPath, Math.max(1, agyBaseSize - 20));
      },
    });
    const agyShrinkPreviewRes = await reqAgyShrink();
    expect(agyPreviewShrinkInjected).toBe(true);
    expect(agyShrinkPreviewRes.status).toBe(409);
    expect(JSON.stringify(await agyShrinkPreviewRes.json())).toContain("source_shrunk");

    // 2b. Growth observed ONLY in final Antigravity disk verification (after post-read fstat) ->
    //     subsequent shrink back to exact preview.maxByteOffset rejects shareAll with 409 source_shrunk!
    await launcher?.close();
    launcher = undefined;
    writeJsonl(agyPath, agyRec(1, "Initial Agy step"), agyRec(2, "Second Agy step"));
    const agyAppended = JSON.stringify(agyRec(3, "Appended right before final Antigravity verify")) + "\n";
    let agyFinalVerifyGrew = false;
    const {
      started: agyStarted,
      getHeaders: agyGetHeaders,
      preview: agyPreview,
      start: startAgy,
    } = await setup(agyPath, {
      antigravityBrainDir: brainDir,
      beforePreviewAntigravityVerify: () => {
        agyFinalVerifyGrew = true;
        appendFileSync(agyPath, agyAppended);
      },
    });
    expect(agyFinalVerifyGrew).toBe(true);
    const agyGrownSize = statSync(agyPath).size;
    expect(agyGrownSize).toBeGreaterThan(agyPreview.maxByteOffset);

    truncateSync(agyPath, agyPreview.maxByteOffset);
    expect(statSync(agyPath).size).toBe(agyPreview.maxByteOffset);

    const agyStartRes = await startAgy();
    expect(agyStartRes.status).toBe(409);
    expect(JSON.stringify(await agyStartRes.json())).toContain("source_shrunk");
    const agyActive = (await (
      await fetch(`${agyStarted.localUrl}/api/launcher/active`, { headers: agyGetHeaders })
    ).json()) as { active: boolean };
    expect(agyActive.active).toBe(false);

    // 2c. When the file is NOT shrunk before shareAll opens it, preview's observedByteLength still
    //     flows into JsonlFileTailer so a shrink right before tailer start (still >= maxByteOffset)
    //     is rejected with 409 source_shrunk!
    await launcher?.close();
    launcher = undefined;
    writeJsonl(agyPath, agyRec(1, "Initial Agy step"), agyRec(2, "Second Agy step"));
    let agy2cGrew = false;
    let agy2cTailerShrink = false;
    let agy2cPreviewOffset = 0;
    const {
      started: agy2cStarted,
      getHeaders: agy2cGetHeaders,
      preview: agy2cPreview,
      start: startAgy2c,
    } = await setup(agyPath, {
      antigravityBrainDir: brainDir,
      beforePreviewAntigravityVerify: () => {
        agy2cGrew = true;
        appendFileSync(agyPath, agyAppended);
      },
      beforeLiveTailerStart: () => {
        agy2cTailerShrink = true;
        // Shrink strictly below the final Antigravity observed size while staying > preview.maxByteOffset.
        truncateSync(agyPath, agy2cPreviewOffset + 8);
      },
    });
    agy2cPreviewOffset = agy2cPreview.maxByteOffset;
    expect(agy2cGrew).toBe(true);
    expect(statSync(agyPath).size).toBeGreaterThan(agy2cPreviewOffset + 8);

    const agy2cStartRes = await startAgy2c();
    expect(agy2cTailerShrink).toBe(true);
    expect(agy2cStartRes.status).toBe(409);
    expect(JSON.stringify(await agy2cStartRes.json())).toContain("source_shrunk");
    const agy2cActive = (await (
      await fetch(`${agy2cStarted.localUrl}/api/launcher/active`, { headers: agy2cGetHeaders })
    ).json()) as { active: boolean };
    expect(agy2cActive.active).toBe(false);
  });
});
